"""单元测试：CLI 命令行接口。"""

import json
import pytest
from yyds_port.cli.main import main


def test_cli_help(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "yyds-port" in captured.out


def test_cli_find(capsys):
    ret = main(["find", "--start", "38000", "--end", "39000"])
    assert ret == 0
    captured = capsys.readouterr()
    port_val = int(captured.out.strip())
    assert 38000 <= port_val <= 39000


def test_cli_find_positional_arg(capsys):
    # 测试 yyds-port find 38000 位置参数语法
    ret = main(["find", "38000"])
    assert ret == 0
    captured = capsys.readouterr()
    port_val = int(captured.out.strip())
    assert port_val >= 38000


def test_cli_find_range_positional_arg(capsys):
    # 测试 yyds-port find 38000 38050 位置参数区间语法
    ret = main(["find", "38000", "38050"])
    assert ret == 0
    captured = capsys.readouterr()
    port_val = int(captured.out.strip())
    assert 38000 <= port_val <= 38050



def test_cli_find_json(capsys):
    ret = main(["find", "--start", "38000", "--end", "39000", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert "port" in data
    assert 38000 <= data["port"] <= 39000


def test_cli_who_free_port(capsys):
    # 找一个必然空闲的端口
    from yyds_port import Port
    free_p = Port.find_free(start=40000, end=41000)

    ret = main(["who", str(int(free_p))])
    # 未被占用时返回 1
    assert ret == 1
    captured = capsys.readouterr()
    assert "FREE" in captured.out


def test_cli_ls_json(capsys):
    ret = main(["ls", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert isinstance(data, list)


def test_cli_rich_markup_escaping(capsys):
    from yyds_port.cli.terminal import print_card, print_error, print_table

    # 包含 IPv6 方括号与闭合标签 [/] 的进程文本不应崩溃或丢失方括号
    print_card("Port [8000]", [("Command", "uvicorn [app] [/]"), ("Status", "LISTEN ([::1]:8000)")])
    print_table(
        ["Port", "Proto", "Address", "PID", "Process", "User"],
        [[8000, "TCP", "[::1]:8000", 123, "proc[/]", "root"]],
    )
    print_error("bad [/red] arg")
    captured = capsys.readouterr()
    assert "[app]" in captured.out
    assert "[/]" in captured.out
    assert "[::1]:8000" in captured.out
    assert "bad [/red] arg" in captured.err


def test_cli_wait_ipv6_parsing_and_validation():
    from yyds_port.cli.commands import _parse_wait_target

    assert _parse_wait_target("[::1]:8000") == ("::1", 8000)
    assert _parse_wait_target("8080") == ("127.0.0.1", 8080)
    with pytest.raises(ValueError):
        _parse_wait_target("::1")

    assert main(["who", "0"]) == 2
    assert main(["free", "22"]) == 2
