"""不依赖 pytest 的最小测试跑法。

为什么需要它：这台机器的 Python 环境里没有 pytest，而单元测试不该因此跑不起来。
约定很简单：任何 tests/test_*.py 里以 test_ 开头的函数，无参数、用 assert 断言，
失败就抛异常。逐条执行，打印通过/失败，最后返回退出码。

用法：
    python tests/run_tests.py                # 跑全部
    python tests/run_tests.py probe_rules    # 只跑 tests/test_probe_rules.py
"""

from __future__ import annotations

import importlib.util
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str]) -> int:
    if argv:
        files = [HERE / f"test_{argv[0]}.py"] if not argv[0].startswith("test_") else [HERE / f"{argv[0]}.py"]
    else:
        files = sorted(HERE.glob("test_*.py"))

    total = failed = 0
    for path in files:
        if not path.exists():
            print(f"[跳过] {path.name} 不存在")
            continue
        try:
            mod = load(path)
        except ModuleNotFoundError as exc:
            # 缺依赖（比如没装 flask）不等于测试失败，跳过并说明缺什么，
            # 否则 CI 里会因为"没装 web 依赖"把整包判红。
            print(f"[跳过] {path.name}：缺依赖 {exc.name}")
            continue
        except Exception:
            print(f"[加载失败] {path.name}")
            traceback.print_exc()
            failed += 1
            continue

        names = sorted(n for n in dir(mod) if n.startswith("test_") and callable(getattr(mod, n)))
        print(f"\n{path.name}（{len(names)} 项）")
        for name in names:
            total += 1
            try:
                getattr(mod, name)()
                print(f"  [ OK ] {name}")
            except Exception as exc:
                failed += 1
                print(f"  [FAIL] {name}: {exc}")
                traceback.print_exc()

    print("\n" + "-" * 46)
    print(f"共 {total} 项，失败 {failed} 项")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
