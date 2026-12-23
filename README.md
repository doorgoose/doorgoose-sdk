# Doorgoose tools

Everything you install to use [Doorgoose](https://doorgoose.com), under the Apache 2.0 licence.

## Command line

```bash
brew install doorgoose/tap/doorgoose
```

On Linux or a server, use the install script. It checks the download against its published checksum first.

```bash
curl -fsSL https://github.com/doorgoose/doorgoose-sdk/releases/download/v0.9.0/install-doorgoose.sh | bash
```

## Pull request check

```yaml
- uses: doorgoose/doorgoose-sdk/actions/pr-gate@v0.9.0
  with:
    api-key: ${{ secrets.DOORGOOSE_API_KEY }}
    workspace: your-workspace
```

## Guard libraries

These sit inside your app and block known attacks. If Doorgoose can't be reached, your app carries on as normal.

| Folder | For | Install |
|---|---|---|
| `guard-node/` | Node.js 20+ and Cloudflare Workers | `npm install https://github.com/doorgoose/doorgoose-sdk/releases/download/v0.9.0/doorgoose-guard-0.9.0.tgz` |
| `guard-go/` | Go 1.22+ | `go get github.com/doorgoose/doorgoose-sdk/guard-go@v0.9.0` |
| `guard-python/` | Python 3.10+ | `pip install "git+https://github.com/doorgoose/doorgoose-sdk.git@v0.9.0#subdirectory=guard-python"` |
| `guard-ruby/` | Ruby 3.0+ | `curl -fsSL https://raw.githubusercontent.com/doorgoose/doorgoose-sdk/v0.9.0/guard-ruby/doorgoose_guard.rb -o lib/doorgoose_guard.rb` |
| `guard-java/` | Java 17+ | Clone this repository, then run `mvn install` in `guard-java` |
| `guard-dotnet/` | .NET 8 | Clone this repository, then add a reference to `guard-dotnet/Doorgoose.Guard.csproj` |
| `guard-php/` | PHP 8.1+ | Clone this repository, then add `guard-php` as a Composer path repository |
| `guard-rust/` | Rust 2021 | `doorgoose-guard-core = { git = "https://github.com/doorgoose/doorgoose-sdk.git", tag = "v0.9.0" }` |

## Checking a Doorgoose receipt

`cli/` is a small tool that checks a signed Doorgoose evidence file without going online.

```bash
go install github.com/doorgoose/doorgoose-sdk/cli/cmd/doorgoose@v0.9.0
doorgoose verify-receipt evidence.json
```

## Reporting a security problem

Email security@doorgoose.com.
