# Working on dmarc-fsharp

Keep DMARC processing in `Dmarc` and CLI behaviour in `Dmarc.App`. Use synthetic reports for regression cases in `Dmarc.Test`.

Run these checks from the repository root.

```sh
nix develop -c dotnet build
nix develop -c dotnet test
```
