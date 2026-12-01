"""Compare extracted regular files in one or more groups with a sender's SHA256SUMS."""
import argparse
import codecs
from collections import Counter, defaultdict
import hashlib
from io import TextIOWrapper
import json
import os
from pathlib import Path
import re
import stat
import sys


def quote(name):
    quoted = json.dumps(str(name), ensure_ascii=False)
    return re.sub(r"[\u007f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]",
                  lambda m: f"\\u{ord(m[0]):04X}", quoted)


def read_manifest(path):
    with path.open("rb") as raw:
        prefix = raw.peek(4)
        if prefix.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
            raise ValueError("清单使用 UTF-32。请另存为 UTF-8 文本后重新核验。")
        encoding = "utf-16" if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8-sig"
        try:
            with TextIOWrapper(raw, encoding=encoding, newline="") as stream:
                return parse_manifest_lines(stream)
        except UnicodeDecodeError as error:
            raise ValueError("无法按清单的文本编码读取。请让发送方按 UTF-8 重新保存清单，再重新核验。") from error


def parse_manifest_lines(stream):
    expected = {}
    first_lines = {}
    for number, line in enumerate(stream, 1):
        line = line.removesuffix("\n").removesuffix("\r")
        if not line:
            continue
        match = re.fullmatch(r"(\\?)([0-9a-fA-F]{64}) [ *](.+)", line)
        if match:
            escaped, digest, name = match.groups()
        else:
            tagged = re.fullmatch(r"(\\?)SHA256 \((.+)\) = ([0-9a-fA-F]{64})", line)
            if not tagged:
                raise ValueError(
                    f"清单第 {number} 行格式无效。请使用 SHA256SUMS 的「64 位哈希、两个空格、相对路径」格式，"
                    "也可使用 SHA256 (相对路径) = 哈希 格式。PowerShell 的 Get-FileHash 表格请按 README 示例导出。"
                )
            escaped, name, digest = tagged.groups()
        if escaped:
            if not re.fullmatch(r"(?:[^\\]|\\[\\nr])*", name):
                raise ValueError(f"清单第 {number} 行含未知转义。请让发送方重新导出该行。")
            name = re.sub(r"\\([\\nr])", lambda m: {"n": "\n", "r": "\r", "\\": "\\"}[m[1]], name)
        name = name.removeprefix("./")
        if ("\0" in name or re.match(r"^[A-Za-z]:[/\\]", name) or
                any(part in ("", ".", "..") for part in name.split("/"))):
            raise ValueError(f"清单第 {number} 行需要包内相对路径，目录之间用 / 分隔：{quote(name)}")
        if os.name == "nt" and ("\\" in name or re.match(r"^[A-Za-z]:", name)):
            raise ValueError(f"清单第 {number} 行含反斜杠或盘符。请按包内原路径用 / 分隔目录：{quote(name)}")
        digest = digest.lower()
        if name in expected:
            detail = "哈希相同，确认后保留一行即可。" if expected[name] == digest else "两行哈希不同，请向发送方确认原文件的哈希。"
            raise ValueError(f"清单第 {number} 行路径重复，与第 {first_lines[name]} 行都是 {quote(name)}。{detail}")
        expected[name] = digest
        first_lines[name] = number
    if not expected:
        raise ValueError("清单中没有文件。")
    return expected


def checked_mode(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"发现链接或重解析点，核验未完成：{quote(path)}")
    return info.st_mode


class PickerUnavailable(Exception):
    pass


def choose_inputs():
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox
    except ImportError as error:
        raise PickerUnavailable("当前 Python 缺少 Tk 文件选择窗口。") from error

    try:
        window = tk.Tk()
        window.withdraw()
        try:
            manifest = filedialog.askopenfilename(parent=window, title="选择发送方的 SHA256SUMS 清单")
            if not manifest:
                raise KeyboardInterrupt
            groups = []
            while True:
                folder = filedialog.askdirectory(
                    parent=window, title=f"选择第 {len(groups) + 1} 个解压根目录", mustexist=True
                )
                if not folder:
                    raise KeyboardInterrupt
                groups.append(Path(folder))
                choice = messagebox.askyesnocancel(
                    "已选择解压目录",
                    f"已选择 {len(groups)} 个目录。还要添加一组吗？\n\n"
                    "是：继续选择\n否：开始核验\n取消：结束本次核验",
                    parent=window,
                )
                if choice is None:
                    raise KeyboardInterrupt
                if not choice:
                    return Path(manifest), groups
        finally:
            window.destroy()
    except tk.TclError as error:
        raise PickerUnavailable("无法打开文件选择窗口。") from error


def prompt_inputs():
    def prompt_path(label):
        value = input(label).strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        return Path(value) if value else None

    print("可粘贴完整路径。清单或第一组目录留空时取消，添加后续目录时留空开始核验。")
    manifest = prompt_path("SHA256SUMS 清单路径：")
    if manifest is None:
        raise KeyboardInterrupt
    groups = []
    while True:
        group = prompt_path(f"第 {len(groups) + 1} 个解压根目录：")
        if group is None:
            if groups:
                return manifest, groups
            raise KeyboardInterrupt
        groups.append(group)


def inventory(roots):
    files = defaultdict(list)
    for root in roots:
        if not stat.S_ISDIR(checked_mode(root)):
            raise ValueError(f"请选择解压目录：{quote(root)}")
        pending = [root]
        while pending:
            for path in pending.pop().iterdir():
                mode = checked_mode(path)
                if stat.S_ISDIR(mode):
                    pending.append(path)
                elif stat.S_ISREG(mode):
                    with path.open("rb") as stream:
                        digest = hashlib.file_digest(stream, "sha256").hexdigest()
                    files[path.relative_to(root).as_posix()].append((path, digest))
                else:
                    raise ValueError(f"无法核验特殊文件：{quote(path)}")
    return files


def compare(expected, files):
    expected_counts = Counter(expected.values())
    actual_counts = Counter(digest for copies in files.values() for _, digest in copies)
    extra_paths = files.keys() - expected.keys()
    missing_paths = expected.keys() - files.keys()
    confirmed_counts = Counter(
        digest for name, digest in expected.items()
        if len(files.get(name, ())) == 1 and files[name][0][1] == digest
    )
    missing_by_hash = defaultdict(list)
    extra_by_hash = defaultdict(list)
    for name in sorted(missing_paths):
        missing_by_hash[expected[name]].append(name)
    for name in sorted(extra_paths):
        for path, digest in files[name]:
            extra_by_hash[digest].append((name, path))
    suspected_renames = {}
    shared_hashes = []
    empty_digest = hashlib.sha256(b"").hexdigest()
    for digest in sorted(missing_by_hash.keys() | extra_by_hash.keys()):
        missing = missing_by_hash.get(digest, [])
        extra = extra_by_hash.get(digest, [])
        if digest == empty_digest and missing and extra:
            shared_hashes.append((digest, missing, extra))
            continue
        pending_expected = expected_counts[digest] - confirmed_counts[digest]
        pending_actual = actual_counts[digest] - confirmed_counts[digest]
        if len(missing) == len(extra) == pending_expected == pending_actual == 1 and len(files[extra[0][0]]) == 1:
            suspected_renames[missing[0]] = extra[0][0]
        elif expected_counts[digest] and (expected_counts[digest] > 1 or actual_counts[digest] > 1):
            shared_hashes.append((digest, missing, extra))
    rename_candidates = set(suspected_renames.values())
    possible_roots = Counter()
    for original, observed in suspected_renames.items():
        copies = files[observed]
        if len(copies) == 1 and observed.endswith("/" + original):
            path, _ = copies[0]
            possible_roots[path.parents[original.count("/")]] += 1
    matched = mismatched = 0
    duplicates = sum(len(copies) > 1 for copies in files.values())
    for name in sorted(extra_paths):
        if len(files[name]) > 1:
            print(f"分组中路径重复 {quote(name)}：清单未列出，各组实际位置如下。")
        for path, _ in files[name]:
            print(f"清单未列出路径 {quote(name)}，位置 {quote(path)}")
    for name, wanted in sorted(expected.items()):
        copies = files.get(name, [])
        if not copies:
            print(f"缺少路径 {quote(name)}")
            if name in suspected_renames:
                print(f"  疑似错名：排除已匹配的原路径后，{quote(suspected_renames[name])} 是唯一与该缺项哈希相同的多出文件。")
            continue
        if len(copies) > 1:
            print(f"分组中路径重复 {quote(name)}：" + "、".join(quote(p) for p, _ in copies))
        for path, digest in copies:
            if digest != wanted:
                mismatched += 1
                print(f"内容不符 {quote(name)}，位置 {quote(path)}\n  清单 {wanted}\n  实际 {digest}")
            elif len(copies) == 1:
                matched += 1
    passed = matched == len(expected) and files.keys() == expected.keys()
    outcome = "核验通过" if passed else "发现差异"
    print(f"{outcome}。路径唯一且 SHA-256 匹配：{matched}/{len(expected)} 项。")
    if not passed:
        unlisted = {name for name in extra_paths if name not in rename_candidates or len(files[name]) > 1}
        print(f"疑似错名 {len(suspected_renames)} 项 · 其余缺项 {len(missing_paths) - len(suspected_renames)} 项 · "
              f"内容不符 {mismatched} 份 · 重复路径 {duplicates} 项 · 其余清单未列出 {len(unlisted)} 项。")
        if unlisted:
            print("清单未列出的文件请先保留，并向发送方确认清单是否完整。")
        for digest, missing, extra in shared_hashes:
            print(f"相同内容待核对 · SHA-256 {digest}")
            if digest == empty_digest:
                print("  所有空文件的哈希都一样，请按原路径核对，无法凭内容判断是否改名。")
            if confirmed_counts[digest]:
                print(f"  保留已按原路径核验通过的 {confirmed_counts[digest]} 项。")
            for name in missing:
                print(f"  清单仍缺 {quote(name)}")
            for _, path in extra:
                print(f"  清单未列出的同内容文件 {quote(path)}")
        if shared_hashes:
            print("请保留这些文件，按清单逐一核对包内完整路径。若原路径仍缺失，请从原包按原路径单独提取到空目录，或向发送方确认对应关系。")
        for folder, count in sorted(possible_roots.items()):
            print(f"可能多选了一层或多层目录。{count} 份内容匹配的文件在 {quote(folder)} 下符合清单里的相对路径，请检查是否应选这个目录，再重新核验。")
        if suspected_renames:
            print("疑似错名请先向发送方确认原路径。")
        if missing_paths or mismatched:
            print("确认缺项或内容不符后，只提取对应条目到另一空目录，核对哈希后放回原组。")
        print("处理差异后，用同一份完整清单和原来的全部分组目录再次核验。")
    return passed


def verify(manifest, groups):
    try:
        for group in groups:
            if not stat.S_ISDIR(checked_mode(group)):
                raise ValueError(f"请选择解压目录：{quote(group)}")
        roots = [p.resolve(strict=True) for p in groups]
        if any(a == b or a in b.parents or b in a.parents
               for i, a in enumerate(roots) for b in roots[i + 1:]):
            raise ValueError("分组目录须互相独立，不能相同或嵌套。")
        manifest_path = manifest.resolve(strict=True)
        if any(manifest_path.is_relative_to(root) for root in roots):
            raise ValueError(
                f"所选清单 {quote(manifest)} 位于解压目录内。请将这份清单移到所有解压目录之外，再选择清单和各组目录。"
            )
        return 0 if compare(read_manifest(manifest), inventory(roots)) else 1
    except (ValueError, OSError) as error:
        print(f"核验未完成：{error}", file=sys.stderr, flush=True)
        return 2


def verify_interactively(picker, retry):
    while True:
        try:
            manifest, groups = picker()
        except PickerUnavailable as error:
            print(f"{error}请在终端输入路径。", file=sys.stderr)
            picker = prompt_inputs
            manifest, groups = picker()
        print(f"正在核验清单 {quote(manifest)}", flush=True)
        for index, group in enumerate(groups, start=1):
            print(f"第 {index} 组 {quote(group)}", flush=True)
        result = verify(manifest, groups)
        if not retry or result == 0:
            return result
        try:
            answer = input("输入 R 并回车可重新选择清单和目录。直接回车结束本次核验：")
        except EOFError:
            return result
        if answer.strip().lower() != "r":
            return result


def main():
    parser = argparse.ArgumentParser(description="按包内相对路径和 SHA-256 核对分组解压目录。")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--choose", action="store_true", help="用窗口选择清单和各个解压目录")
    mode.add_argument("--terminal", action="store_true", help="在终端逐项输入清单和目录路径")
    parser.add_argument("--retry", action="store_true", help="交互核验有差异或读取失败后，可在同一窗口重选")
    parser.add_argument("manifest", type=Path, nargs="?", help="发送方的 SHA256SUMS 清单")
    parser.add_argument("groups", type=Path, nargs="*", help="各组的输出根目录，目录内保留完整包内路径")
    args = parser.parse_args()
    interactive = args.choose or args.terminal
    if interactive and args.manifest:
        parser.error("使用 --choose 或 --terminal 时，请在提示中提供路径。")
    if args.retry and not interactive:
        parser.error("--retry 需要与 --choose 或 --terminal 一起使用。")
    if not interactive and not (args.manifest and args.groups):
        parser.error("请提供清单和至少一个解压目录，也可使用 --choose 或 --terminal。")
    try:
        if interactive:
            picker = prompt_inputs if args.terminal else choose_inputs
            return verify_interactively(picker, args.retry)
        return verify(args.manifest, args.groups)
    except (EOFError, KeyboardInterrupt):
        print("核验已取消。请重新选择完整清单和所有解压目录后再核验。", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")
    sys.stderr.reconfigure(errors="backslashreplace")
    sys.exit(main())
