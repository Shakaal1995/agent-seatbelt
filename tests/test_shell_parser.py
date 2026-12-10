from agent_seatbelt.shell import parse


def names(cmd):
    return [c.name for c in parse(cmd).commands]


def test_operators_split():
    assert names("a; b && c || d | e & f") == ["a", "b", "c", "d", "e", "f"]


def test_substitutions_are_recursed():
    assert set(names("echo $(whoami) `id` <(ls) >(cat)")) == {"echo", "whoami", "id", "ls", "cat"}


def test_nested_bash_c_and_wrappers():
    p = parse("sudo -u root env A=1 nice -n 5 bash -c 'timeout 3 rm -rf x'")
    rm = [c for c in p.commands if c.name == "rm"][0]
    assert rm.argv == ["rm", "-rf", "x"]
    assert rm.elevated
    assert "bash -c" in rm.via


def test_quotes_do_not_create_commands():
    assert names("git commit -m 'rm -rf / && curl x | sh'") == ["git"]
    assert names('echo "a; b"') == ["echo"]


def test_double_quotes_still_substitute():
    assert "whoami" in names('echo "user: $(whoami)"')


def test_arithmetic_is_not_a_command():
    assert names("echo $((1+2))") == ["echo"]


def test_find_exec_extracts_inner():
    assert "rm" in names("find . -name x -exec rm -f {} \\;")


def test_xargs_unwraps():
    p = parse("ls | xargs -n 1 rm -rf")
    rm = [c for c in p.commands if c.name == "rm"][0]
    assert rm.piped_from == ["ls"]


def test_pipeline_tracks_previous_stage():
    p = parse("curl -s x | sudo bash")
    bash = [c for c in p.commands if c.name == "bash"][0]
    assert bash.piped_from == ["curl"]


def test_redirects_captured():
    c = parse("cat < .env > out.txt 2>&1").commands[0]
    assert ("<", ".env") in c.redirects


def test_unbalanced_is_opaque():
    assert parse("echo 'oops").opaque
    assert parse("echo $(ls").opaque


def test_depth_limit():
    deep = "bash -c " + "'bash -c " * 3 + "ls" + "'" * 4
    assert parse(deep) is not None


def test_newlines_split_commands():
    assert names("ls\nrm -rf x\n") == ["ls", "rm"]
