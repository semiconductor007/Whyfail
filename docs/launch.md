# Whyfail 0.2.1 发布文案草稿

以下内容供仓库公开代码后使用。发布前从公开地址试装一次，确认 CI 徽章和链接可用。

## V2EX · 分享创造

**标题**

GitHub 网页能开，Git 却连不上。我写了个给开发者和 AI 一起用的排障 CLI

**正文**

写 Whyfail 的时候，我就碰到了它想解决的问题。

同一台机器，普通 HTTPS 请求能访问 GitHub，Git 却一直报本地端口拒绝连接。查到最后，Git 给 github.com 单独设了一个代理，指向的端口和终端环境变量里的不一样。

这种时候，直接把报错扔给 AI，往往还得来回贴环境变量、解释器路径、驱动版本。更麻烦的是，换个终端复制信息，现场可能就变了。

所以我做了 Whyfail。在出错的终端里运行：

```sh
whyfail net
whyfail env
whyfail doctor --ai
```

修复前后各跑一次 `whyfail env --json`，保存为 before.json 和 after.json，然后用 `whyfail diff before.json after.json` 对比。MCP 客户端还能用快照 ID 做同样的复查。

前两个命令分别查网络和开发环境。第三个给 AI 一份精简 JSON，保留问题、相关证据、建议适用的条件，以及修完怎么复查。比如 Git 单独配置的端口连不上，普通 HTTPS 成功这条记录也会留下来，帮助排除整个站点不可达的猜测。

环境这边会检查 pip 和 Python 是否属于同一个环境，分开看 NVIDIA 驱动、nvcc 和 PyTorch 的 CUDA 构建，也会看 Apple Silicon 上的 Rosetta 和 MPS。

工具本身不调用大模型，不自动修改配置。网络检查会请求几个开发站点和参考 DNS。分享报告之前，还是请检查一下内网地址和本地路径。

```sh
uv tool install git+https://github.com/semiconductor007/Whyfail.git
```

项目地址 https://github.com/semiconductor007/Whyfail

最想收集的是误判案例。比如你有一套正常工作的代理或 Python 环境，Whyfail 却亮了红灯。欢迎贴一小段脱敏后的结果，再告诉我哪条证据能证明它判断错了。

## Reddit · r/Python

**Title**

I built Whyfail to capture the evidence behind proxy, pip and GPU failures in the shell where they happen

**Body**

While building this CLI, I ran into a useful test case. HTTPS requests to GitHub succeeded, but Git got a connection refusal. Git had its own proxy configured for github.com, pointing to a different local port.

A failed request was only half the story. The successful request helped narrow down the cause. That shaped how I designed the JSON output.

**What it does**

Run `whyfail net` to compare direct and proxied connections, DNS answers and Git’s GitHub proxy. Run `whyfail env` to compare PATH pip with the target interpreter and inspect CUDA or MPS availability.

`whyfail doctor --ai` keeps findings and their supporting observations, including relevant successes. Each actionable finding has a condition, commands to consider and a way to verify the result. You can read it yourself or share a reviewed copy with a coding assistant.

Use `whyfail diff` to check a repair or compare two local snapshot IDs with an MCP client.

**Who it’s for**

Python developers debugging a difference between their shell, project environment and tooling. If you install the CLI with pipx or uv, it probes a separate target interpreter. You can override the choice with `--python`.

**Implementation and limits**

Typer and Rich are the two direct runtime dependencies. The probes use the standard library, including a SOCKS5 implementation and TLS over an existing tunnel. Torch is imported in the target subprocess.

Network checks contact external services and a reference DNS resolver. The tool never sends reports to a model or applies suggested changes. PAC execution and enterprise authentication are outside the MVP.

**Try it**

```sh
uv tool install git+https://github.com/semiconductor007/Whyfail.git
whyfail env --ai
```

Source and offline tests — https://github.com/semiconductor007/Whyfail

I’d especially appreciate examples where the interpreter selection or GPU checks produce a false positive. What extra observation would distinguish your working setup from a broken one?

## X

GitHub loads. Git fails. One stale proxy setting explained both.

I built Whyfail to check proxy routes, DNS, pip, CUDA and MPS. Run `whyfail doctor --ai` for a compact report with evidence and verification steps.

https://github.com/semiconductor007/Whyfail
