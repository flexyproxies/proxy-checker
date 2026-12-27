# Proxy checker

Check a list of HTTP and SOCKS5 proxies from the command line: does it work, which IP and country does it show, and how long does a request take. One Python file, no packages, any provider.

```text
$ python proxy_checker.py -f proxies.txt
PROXY                 STATUS  TYPE    EXIT IP       LOCATION                    TIME
proxy.example:7777    ok      http    203.0.113.7   Berlin, DE                  812 ms
proxy.example:1080    ok      socks5  203.0.113.25  Madrid, ES                  940 ms
proxy.example:7777    failed  -       -             wrong username or password  -

2 of 3 working
```

## Use it

You need Python 3.9 or newer.

```bash
git clone https://github.com/FlexyProxies/proxy-checker
cd proxy-checker
python proxy_checker.py HOST:PORT:USERNAME:PASSWORD
```

A whole list, one proxy per line:

```bash
python proxy_checker.py -f proxies.txt
```

Save the result:

```bash
python proxy_checker.py -f proxies.txt -o csv > result.csv
```

## Formats

```text
host:port
host:port:username:password
username:password@host:port
http://username:password@host:port
socks5://username:password@host:port
```

Without `http://` or `socks5://` both protocols are tried. Empty lines and lines starting with `#` are skipped.

## Options

| Option | Meaning | Default |
|---|---|---|
| `-f`, `--file` | File with one proxy per line, `-` for standard input | |
| `-o`, `--output` | `table`, `json` or `csv` | `table` |
| `-t`, `--timeout` | Seconds to wait per step | 15 |
| `-w`, `--workers` | Checks at the same time | 10 |
| `--url` | Your own test page. It must answer with status 200, and JSON with `ip`, `country` and `city` fills the columns | `https://ipinfo.io/json` |

The exit code is 0 when all proxies work and 1 when at least one fails, so you can use it in scripts.

## Good to know

- **Logins stay private.** Usernames and passwords are only sent to your proxy and never printed.
- **The test page sees the exit IP** of each proxy. By default that is [ipinfo.io](https://ipinfo.io), which limits free requests. For long lists use your own page with `--url`.
- **Each check uses a little proxy traffic.**
- **Locations are estimates.** IP databases disagree at times.
- **"Working" means the test page was reachable.** Another website can still block the same IP.

## No terminal?

Use the free [online proxy checker](https://flexyproxies.com/tools/proxy-checker?utm_source=github&utm_medium=proxy-checker).

## Tests

```bash
python -m unittest discover -s tests
```

Made by [Flexyproxies](https://flexyproxies.com/?utm_source=github&utm_medium=proxy-checker), residential, mobile and ISP proxies. [MIT license](LICENSE).
