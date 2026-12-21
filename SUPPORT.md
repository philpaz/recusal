# Support

Recusal is maintained by one person, with help from its contributors. Support is through
GitHub and email, and is best effort: there are no paid plans and no guaranteed response times.

## Where to ask

- **A question, a bug or an idea:** open an
  [issue](https://github.com/philpaz/recusal/issues). For a bug, include the Recusal
  version (`python -m recusal --version`), your Python version, and the smallest input
  that shows it.
- **Anything you would rather not ask in public:** write to recusalio@gmail.com.
- **A security problem:** report it privately, as described in [`SECURITY.md`](SECURITY.md).
  Please don't open a public issue for it.
- **A framework that isn't listed:** we are deep testing the nine adapters now, and
  will look to add more in the future. The core gates any Python agent loop that lets you
  check a tool call before it runs;
  [`docs/EXTENDING.md`](docs/EXTENDING.md) shows how, and questions are welcome.

## What is supported

- **Recusal itself:** the latest minor release receives fixes, on Python 3.9 or newer.
  The details, and what each version number promises, are in [`STABILITY.md`](STABILITY.md).
- **Framework integrations:** each runtime marked Tested in the README's
  [Works with](README.md#works-with) table, at the exact versions the README names.
  Newer framework releases are checked every week; how that works, and what happens when
  a release breaks an integration, is in [`STABILITY.md`](STABILITY.md#integrations).
- **Runtimes marked Coming or Wanted, or not listed,** are not supported yet. Their issues say where
  the work stands.
