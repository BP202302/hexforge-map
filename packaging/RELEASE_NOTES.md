## Downloads

| | Windows | macOS (Apple silicon) | macOS (Intel) | Linux |
|---|---|---|---|---|
| **Desktop app** (window, click and scan) | `HexForgeMap-…-windows-x64.exe` | `HexForgeMap-…-macos-arm64.zip` | `HexForgeMap-…-macos-x64.zip` | `HexForgeMap-…-linux-x64.tar.gz` |
| **Lite** (command line, one small file) | `hexforge-map-lite-…-windows-x64.exe` | `hexforge-map-lite-…-macos-arm64.tar.gz` | `hexforge-map-lite-…-macos-x64.tar.gz` | `hexforge-map-lite-…-linux-x64.tar.gz` |

Nothing to install: download, unpack if needed, run. Checksums are in `SHA256SUMS.txt`.

The executables are not code-signed yet, so the first launch shows a warning:

- **Windows:** SmartScreen says "Windows protected your PC". Click **More info**, then **Run anyway**.
- **macOS:** right-click **HexForge Map.app**, choose **Open**, then **Open** again. For the lite build, run `xattr -d com.apple.quarantine hexforge-map` once.
- **Linux:** `chmod +x hexforge-map` if your unpacker dropped the permission.

With Python 3.11+ you can skip the downloads: `pipx install git+https://github.com/BP202302/hexforge-map`.

## What's new in 0.2.0

- **Desktop app.** Pick a folder, scan, browse findings and routes, open the map, export JSON, SARIF or Markdown. English and Spanish.
- **Four more stacks.** Go (Gin, Echo, chi, Fiber, gorilla/mux, net/http), Java and Kotlin (Spring, including `SecurityFilterChain` rules), PHP (Laravel route groups, resources and controller middleware) and Ruby (Rails routes with `before_action`, Sinatra).
- **22 new rules** for those languages: SQL built with strings, shell commands, file includes, Kernel#open, unsafe deserialization, mass assignment, CSRF turned off, TLS checks off and more.
- **Dependencies** from `go.mod`, `pom.xml`, `build.gradle`, `composer.json`/`composer.lock` and `Gemfile`/`Gemfile.lock`.
- **Less noise.** Minified bundles, commented-out defaults, dev and test configs, and optional-auth middleware (`AuthMiddleware(false)`, `auth:optional`) no longer raise findings.
