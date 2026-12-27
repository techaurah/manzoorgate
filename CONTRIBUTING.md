# Contributing

Issues and small pull requests are welcome.

- Keep it standard library only, read-only, and network-free. ManzoorGate must never run a command a record describes.
- Add a unit test for every new check.
- Keep findings specific: name the missing receipt, say why it matters, and say what to record instead.
- Run `python -m unittest -v` and `python manzoorgate.py examples/good-approvals.json --fail-on high` before opening a pull request, and describe the change, the test result, and any risk in the pull request body.
