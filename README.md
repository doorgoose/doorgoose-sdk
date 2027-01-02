# Doorgoose tools

Everything you install to use [Doorgoose](https://doorgoose.com), under the Apache 2.0 licence.

## Command line

```bash
brew install doorgoose/tap/doorgoose
```

On Linux or a server, use the install script. It checks the release signature and the checksum first, and needs openssl.

```bash
curl -fsSL https://app.doorgoose.com/install.sh | bash
```

To update a server from 0.9.3, run the same line again with `sudo bash` in place of `bash`. The update needs openssl.

Then get the scanners once, and check a folder.

```bash
doorgoose setup
doorgoose scan . --fail-on high
```

`setup` downloads gitleaks, trivy, opengrep and the opengrep rules into your home folder, on macOS and Linux. It checks every download and never needs root.

If a scanner is missing or fails, the scan says it is incomplete and exits with code 3, so it can't pass by mistake. `doorgoose scan --help` lists every exit code.

The [opengrep rules](https://github.com/opengrep/opengrep-rules) have their own licence, LGPL 2.1 with the Commons Clause. It does not let you sell a product or service that mostly relies on them.

## Pull request check

```yaml
- uses: doorgoose/doorgoose-sdk/actions/pr-gate@v0.9.15
  with:
    api-key: ${{ secrets.DOORGOOSE_API_KEY }}
    workspace: your-workspace
```

## Guard libraries

These sit inside your app and block known attacks. If Doorgoose can't be reached, your app carries on as normal.

| Folder | For | Install |
|---|---|---|
| `guard-node/` | Node.js 20+ and Cloudflare Workers | `npm install https://github.com/doorgoose/doorgoose-sdk/releases/download/v0.9.15/doorgoose-guard-0.9.15.tgz` |
| `guard-go/` | Go 1.22+ | `go get github.com/doorgoose/doorgoose-sdk/guard-go@v0.9.15` |
| `guard-python/` | Python 3.10+ | `pip install "git+https://github.com/doorgoose/doorgoose-sdk.git@v0.9.15#subdirectory=guard-python"` |
| `guard-ruby/` | Ruby 3.0+ | `curl -fsSL https://raw.githubusercontent.com/doorgoose/doorgoose-sdk/v0.9.15/guard-ruby/doorgoose_guard.rb -o lib/doorgoose_guard.rb` |
| `guard-java/` | Java 17+ | Clone this repository, then run `mvn install` in `guard-java` |
| `guard-dotnet/` | .NET 8 | Clone this repository, then add a reference to `guard-dotnet/Doorgoose.Guard.csproj` |
| `guard-php/` | PHP 8.1+ | Clone this repository, then add `guard-php` as a Composer path repository |
| `guard-rust/` | Rust 2021 | `doorgoose-guard-core = { git = "https://github.com/doorgoose/doorgoose-sdk.git", tag = "v0.9.15" }` |

## Checking a download by hand

The install script and `doorgoose update` do this for you. The public key comes from the app, so a changed download can't bring its own.

```sh
base=https://github.com/doorgoose/doorgoose-sdk/releases/download/v0.9.15
curl -fsSLO $base/doorgoose_0.9.15_linux_amd64.tar.gz -O $base/SHA256SUMS.txt -O $base/SHA256SUMS.txt.sig
curl -fsSL https://app.doorgoose.com/install.sh | sed -n '/^-----BEGIN PUBLIC KEY/,/^-----END PUBLIC KEY/p' > doorgoose.pub
openssl dgst -sha256 -verify doorgoose.pub -signature SHA256SUMS.txt.sig SHA256SUMS.txt
sha256sum --check --ignore-missing SHA256SUMS.txt
```

The first check has to say `Verified OK` and the second has to say `OK` after the file name. If one of them doesn't, don't install the file.

## Checking a Doorgoose receipt

`cli/` is a small tool that checks a signed Doorgoose evidence file without going online.

```bash
go install github.com/doorgoose/doorgoose-sdk/cli/cmd/doorgoose@v0.9.15
doorgoose verify-receipt evidence.json
```

## Reporting a security problem

Email security@doorgoose.com.
