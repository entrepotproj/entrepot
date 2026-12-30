# Contributing to Entrepot

Thanks for your interest! Bug reports, ideas and pull requests are all
welcome.

* **Questions and bugs**: open an [issue](https://github.com/entrepotproj/entrepot/issues/new/choose).
* **Security problems**: report them privately, as described in
  [SECURITY.md](SECURITY.md), not in an issue.
* **Larger changes**: open an issue first to agree the approach, so your
  work fits the design.

## Development setup

You need Go 1.27+, Node 22+ and Postgres 14+ (for the integration tests).
The [README](README.md#development) lists the layout of the code.

```bash
make ui build          # build the React UI and the server (bin/entrepot)
make test              # unit and integration tests, with the race detector
make lint              # gofmt and go vet
make gen               # regenerate the API server, Go client and UI types
make helm-lint
```

`make test` reads the database from `TEST_DATABASE_URL` (by default
`postgres://postgres@localhost:5432/postgres`); each test creates and drops
its own database. For a full local stack with Keycloak and MinIO, run
`make dev-up` (see the [quick start](README.md#quick-start-docker-compose)).

## Making a change

* **The API is spec-first**: edit `api/openapi.yaml`, then run `make gen` and
  commit the generated code with your change. CI fails if it is stale.
* **Add tests** for behaviour you add or fix. Scanning, formats and the API
  have integration tests that run against Postgres; see the `*_test.go`
  files next to the code.
* **Document** user-facing changes in `docs/`.
* Keep pull requests focused: one change per PR is easier to review and
  release.

## Commit messages and releases

Releases are automatic: semantic-release reads the commit messages on `main`
(see [docs/releasing.md](docs/releasing.md)). Commits follow
[Conventional Commits](https://www.conventionalcommits.org/):

| Type | Releases |
|---|---|
| `fix:` or `perf:` | a patch |
| `feat:` | a minor version |
| `feat!:`, or a `BREAKING CHANGE:` footer | a major version |
| `docs:`, `chore:`, `ci:`, `test:`, `refactor:` | nothing |

For example: `fix(npm): keep dist-tags when a version is deleted`. When a
pull request is squash-merged, its title becomes the commit message, so it
must follow the convention too.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
