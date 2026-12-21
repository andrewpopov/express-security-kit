# express-security-kit docs

Durable docs only. Release notes live in `CHANGELOG.md`; the kit's own
machinery is documented in the root `SECURITY.md` and `README.md`.

| Folder | What it holds | Default kind |
|---|---|---|
| [architecture/](./architecture/) | The rules an implementer must not break, each with its guard | architecture |
| [guides/](./guides/) | How to adopt the kit and how to do security work in a consuming service | guide |

## Where does X go

- Moving hand-rolled security code onto the kit: `guides/`.
- Practices for security review and verification: `guides/`.
- Rules the code must keep (core isolation, fail-open and fail-closed): `architecture/rules.md`.
- How the kit's modules work and every export: the root `README.md` (`## API`) and `SECURITY.md`.
