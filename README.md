# FnClash

这是给现有家庭网关制作的飞牛 fnOS 原生管理应用。飞牛负责登录，应用仅允许管理员操作。Mihomo 继续由原来的 Docker Compose 项目独立运行。关闭或停止应用后，旁路由仍然可以转发流量。

## 使用

请先用管理员账号登录飞牛，从飞牛桌面或飞牛手机 App 的应用列表打开「FnClash」。内网和外网使用同一入口。单独打开网址或使用旧书签无法管理旁路由。建议在可信 HTTPS 下管理，HTTP 不能保护会话和管理内容。

手机建议使用飞牛 App 1.36.0 及以上版本，搭配 fnOS 1.2.0401 及以上版本。手机端使用飞牛的 WebUI 容器，保留原生导航栏，竖屏用底栏切换页面，横屏用侧栏。进入时跟随飞牛主题，手动切换外观只在本次打开期间生效。表单从底部展开，点输入框后再显示键盘。容器收到系统返回操作时，先关闭表单，再从分流规则回到工具。具体的返回手势由客户端决定。可参考[应用入口](https://developer.fnnas.com/docs/core-concepts/app-entry/)和[平台配置](https://developer.fnnas.com/api/platform-config/)。

从 1.0 系列升级时，如页面提示，点「启用全部节点」。应用会备份当前配置，保留原有的分流规则、正在使用的订阅和手选节点。旧的主订阅和备用订阅会作为独立的配置显示。没有填写的订阅不会产生空白卡片。重载期间连接可能短暂中断，重载失败或找不到原节点时应用会尝试恢复。

「配置」右上角的加号用于添加订阅。可以为各份配置单独命名、修改和删除。没有预设的订阅数量上限，整个配置文件最多 2 MiB。添加不会自动切换，点击「使用此配置」并确认后才启用。一次启用一份，使用中的配置每 6 小时刷新。各份配置分别缓存，切换回来时优先恢复上次选中的节点。请先切换到其他配置再删除当前配置。删除前自行保留原始链接。

订阅支持使用公网域名（含中文 IDN 域名）或公网 IP 的 HTTP 和 HTTPS 链接，支持自定义端口，末尾 `#` 备注会自动忽略。保存域名订阅时会检查域名解析结果，拒绝内网、回环及保留地址。页面只显示来源域名或 IP 并标识 HTTP 订阅，链接加密后提交给飞牛。启用或更新 HTTP 订阅时，飞牛到订阅源之间会明文传输链接和节点信息，可能被截获或篡改。请只使用可信的订阅源，优先选择 HTTPS。外网登录飞牛也建议使用 HTTPS。

应用取用 Mihomo 支持的代理节点，保留网关自身的 DNS、TUN、规则和管理设置。

「代理」显示当前订阅的全部可选节点，可按名称或协议搜索。点节点名称切换，不会自动切换节点。进入页面时会优先展示 Mihomo 已有的延迟记录，并对尚无记录的节点调用 Mihomo 原生批量测速接口一次性并发测速（`http://www.gstatic.com/generate_204`，超时 3 秒）；也可点击「全部测速」一键重测或点击单个节点右侧延迟单独重测。延迟按快慢以绿、橙、红着色，测速期间不阻塞选节点和其他操作。仪表盘可直接切换节点和出站模式。流量图用同一纵轴展示最近一分钟的上传和下载速度。速度由相邻两次采样计算，刚打开页面时需等几秒。环形图显示本期订阅已用的流量比例。点击右上角的月亮或太阳可切换外观。「实时连接」支持暂停和过滤，应用不保存浏览历史。

默认使用规则模式，国内和未知地址直连，明确的海外地址走所选节点。临时切换全局和直连模式会影响所有使用该网关的设备，重载配置后恢复规则模式。

「工具」中的「分流规则」支持查看内核规则和管理最多 64 条域名后缀规则。自定义规则按列表顺序生效，优先级低于局域网和国内直连规则，高于海外规则。启用订阅、更换使用中的链接或修改规则会重载内核。正常使用无需编辑系统文件。

「工具」中的「检查更新」会按需向公开仓库 [zydovech/fnos-fnclash](https://github.com/zydovech/fnos-fnclash/releases) 查询最新正式版（不会在后台自动联网检查）。发现新版本并确认更新后，服务端会校验 `SHA256SUMS.txt`、安装包 `manifest` 与内部 `app.tgz` 校验和、x86-64 ELF 格式及新程序 `-version` 自检，通过后原子写入 `$TRIM_PKGVAR/updates/lan31`（保留 `.prev` 备份）并平滑重启面板进程，不影响 Mihomo 旁路由转发。后续若通过飞牛应用中心安装更高版本的 `.fpk`，启动脚本会自动切回应用包内置程序并清理旧的自更新副本。

## 维护

此包为 x86-64 环境制作，需要支持统一网关的 fnOS。应用以专用用户 lan31 运行，接收请求的套接字为 `$TRIM_APPDEST/app.sock`。服务校验内核提供的本地进程身份、飞牛管理员标记和用户编号。面板数据和管理操作都要携带与当前管理员绑定的防伪令牌。应用重启后请从飞牛重新打开。页面和接口只从本地应用包加载，浏览器没有通用的内核管理接口。

飞牛统一网关仍需保留内部路由。桌面端校验同源飞牛桌面窗口。HTTP 下若缺少请求上下文，需要保留桌面首页的 Referer。移动端根据官方 SDK 使用的 FNAppVer 标识返回引导凭据。此凭据不能读取面板数据或修改设置。前端只在顶层 WebView 检测到飞牛 App 的原生接口后才请求管理凭据。只有飞牛网关确认管理员会话，面板才会加载。平台信息和应用信息只用于后台同步主题，两者都无法读取或响应超时时，界面跟随系统外观。管理凭据交换时校验管理员身份、飞牛客户端版本、引导凭据与请求来源。缺少 App 接口、登录失效和网关故障会分别提示。浏览器入口限制无法对客户端做硬件或签名认证，身份鉴别由飞牛网关和应用的管理员校验负责。

安装包不包含订阅地址、密钥、控制目录或 Docker 镜像。首次接入需单独配置 Mihomo。启动脚本会自动按顺序识别 `$TRIM_PKGVAR/control` 以及各存储卷下的 `/vol*/lan31-control` 目录，现有部署升级后无需额外新增配置文件；仅当目录放在自定义位置时，才需在 `$TRIM_PKGVAR/env` 中通过 `PANEL_DIR=/path/to/control` 指定。内网网关与 DNS 展示为可选项，未配置时自动隐藏；如需展示一键复制入口，可在 `config.yaml` 的 `x-lan31.gateway` 或 `$TRIM_PKGVAR/env` 的 `GATEWAY_IP` 中设置。控制目录需由应用用户持有，模式 0700。内核的管理套接字免密，不能把目录或文件共享给其他用户。配置文件使用 0600 权限。卸载重装可能分配新的 UID，需核对目录和配置文件属主，不能放开目录权限。

原项目保留现有的外部网络和状态卷。额外挂载整个控制目录到 `/root/.config/mihomo/panel`，使用 `-d /root/.config/mihomo -f /root/.config/mihomo/panel/config.yaml`。该配置使用 `external-controller-unix: ./panel/core.sock` 和 `profile.store-selected: true`，应用会自动识别 `proxy-groups` 中的首个 `select` 主策略组。不需要开放 9090 端口。文件替换是原子的，单独挂载配置文件会让内核继续读旧版本。

运行时使用控制目录下的 `config.yaml`。升级多订阅前的原始文件在同目录 `config.yaml.before-profiles`。如需回退，要先保存后续修改，再把该备份恢复为权限和属主不变的 `config.yaml`，并让内核重新加载。最近一次配置写入前的快照在同目录 `config.yaml.last-good`。迁移前请在原 Docker Compose 项目目录中自行保留原配置和 Compose 文件备份。配置和备份中含有订阅凭据，不应公开或加入源码仓库。迁移后原项目目录内的旧 `config.yaml` 不再用于启动。

若要撤销接入，先保存面板启用后需要保留的改动，核实迁移备份与原始文件，再恢复原 Compose 文件和原配置，在原项目内重新构建。保留外部网络和数据卷。恢复后验证 DNS、国内直连和海外出口。仅停止或卸载管理应用无须撤销接入。

## 代码结构

| 目录 | 内容 |
| --- | --- |
| [server/](server/) | Go 服务和测试。入口在 `main.go`，飞牛会话与页面访问在 `gateway.go`，管理接口在 `api.go`，Mihomo 通信在 `core.go`，发布检查与自更新在 `update.go`。 |
| [web/](web/) | 桌面和手机共用的页面与脚本。`assets.go` 列出打包资源，前端测试放在 [web/tests/](web/tests/)。 |
| [fpk/](fpk/) | 飞牛安装清单、入口图标、权限配置和启停脚本。 |
| [scripts/](scripts/) | 构建并清理归档属主元数据的飞牛打包脚本。 |
| [licenses/](licenses/) | 随应用分发的第三方许可和声明。 |

## 构建与测试

图标取自 [FlClash 的应用图标](https://github.com/concord-net/FlClash/blob/dc3f620159197a3bfeb99f6d70185266d314de42/assets_source/images/icon/app.svg)，保留原始矢量文件 `web/icon.svg` 和上游许可 [LICENSE.FlClash](licenses/LICENSE.FlClash)。飞牛安装包和入口使用该图标的 64 和 256 像素 PNG。FnClash 是独立的飞牛管理应用。

在仓库根目录运行以下命令。构建需要 Go 1.24.3 或更高版本、Python 3 和飞牛官方 fnpack 1.3.4。通过 [飞牛开发文档](https://developer.fnnas.com/docs/cli/fnpack/) 获取打包工具，核对来源和校验值。打包脚本会自动注入版本号并将 `.fpk` 与内部 `app.tgz` 的 tar 属主统一规整为 `root:root`，避免泄露构建机用户名。安装包为未签名版本，无需发布到应用中心。

```sh
FNPACK=/absolute/path/to/fnpack ./scripts/build.sh
```

安装包（`dist/FnClash-<version>-x86_64.fpk`）和 SHA-256 校验文件写入 `dist/`。Go 编译时直接嵌入网页资源，无需预先安装前端测试依赖。

### 运行测试

测试使用 Node.js 24。将 `CHROME_PATH` 指向本机 Chrome 或 Chromium 可执行文件。

```sh
go vet ./...
go test -race ./...
npm --prefix web ci
CHROME_PATH=/absolute/path/to/chrome npm --prefix web test
```

单独运行桌面或手机测试可使用 `npm --prefix web run test:desktop` 或 `CHROME_PATH=/absolute/path/to/chrome npm --prefix web run test:mobile`。前端测试会模拟飞牛桌面窗口、手机 App 消息和订阅数据。发布前仍建议在真机确认入口和返回手势。

指定 `MIHOMO_BIN` 可额外运行内核集成测试。测试启动独立的 Mihomo 实例和本机回环订阅服务，禁用 TUN 和 DNS。

```sh
MIHOMO_BIN=/absolute/path/to/mihomo go test -race -count=1 ./server
```

安装包内的 `web/trim.js` 来自[飞牛 SDK 0.7.0](https://www.npmjs.com/package/@trimjs/web-app/v/0.7.0) 的 `dist/index.js`，SHA-256 为 `589e8d1dd5ffce5ac033b9aab54d61f72d39acab3373fc63eeef6d4ef89b65fd`。打开应用时无需访问外部脚本服务。没有申请文件或后端平台权限。
