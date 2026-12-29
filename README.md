# tianyiyun — 天翼云盘自动签到

该 Python 脚本用于“天翼云盘”每日自动签到，适配 **青龙面板**（以下步骤在青龙 v2.19.2 测试正常）。支持多账号、Telegram 推送、WxPusher 表格推送，日志对手机号中段脱敏。

---

## 版本说明

- **2026.12.29（最新）** 修复天翼账号 WAP 登录页升级 v5.0 后出现的 `❌ 错误：获取RSA密钥失败`：
  - `login.html` 不再内嵌 `j_rsaKey`，改为 `POST https://open.e.189.cn/api/logbox/config/encryptConf.do` 动态获取 `pre`（加密前缀，如 `{NRP}`）和 `pubKey`（Base64 DER 公钥）；
  - 获取配置后需先 `GET login.html` 初始化登录会话 Cookie；
  - 登录提交改为 `GET https://open.e.189.cn/api/logbox/oauth2/loginSubmit.do`（JSONP 查询串，`callbackMsg=callbackMsg`），字段 `userName` / `epd` 均为 `pre + hex(RSA PKCS#1 v1.5 加密)`，并携带 `apptype=wap, appKey, accountType, dynamicCheck=false, returnUrl, isConfigurable, isOauth2, state, paramId, lt, REQID`。
- **2026.11.25** 合并上游登录修复；抽奖活动已失效，移除抽奖功能；保留本版特色：Telegram 推送 / WxPusher 表格推送 / 手机号中段脱敏。
- **2026.05.28** 上游修复登录接口错误。
- **2025.05.09** 推送改为表格单次推送，简化日志。
- 原作者：<https://www.52pojie.cn/thread-1231190-1-1.html>，出处：<https://github.com/vistal8/tianyiyun>。

---

## 1. 准备脚本文件

将最新的 `tianyiyun.py` 保存到青龙面板中：可通过青龙面板的 **脚本管理** 上传该文件，或新建文件后把内容粘贴进去。文件路径通常为 `/ql/data/scripts/tianyiyun.py`。

---

## 2. 安装依赖

脚本用 Python 编写，只依赖两个库：`requests` 和 `rsa`（均为青龙 Python 环境常见自带库，如缺失按下面步骤安装）。

1. 登录青龙面板，左侧菜单点击 **依赖管理**。
2. 选择 **Python3** 选项卡。
3. 点击右侧 **新建依赖**，依次输入：

   * `requests` → 确定
   * `rsa` → 确定
4. 等待状态变为 **已安装** 即可（通常一两分钟）。

> 也可在青龙容器内直接执行：`pip3 install requests rsa`（或在面板“配置文件”的 `extra.sh` / `task_before.py` 中按需安装）。

---

## 3. 配置环境变量

在青龙面板 **环境变量** 页面添加（名称区分大小写）：

### 必填

| 变量名 | 说明 |
| --- | --- |
| `ty_username` | 天翼云盘用户名（通常是手机号），多个账号用 `&` 分隔 |
| `ty_password` | 天翼云盘密码，多个账号用 `&` 分隔，顺序需与账号一一对应 |

示例（两个账号）：

```
ty_username = 13812345678&13987654321
ty_password = abcdefg&hijklmn
```

### 可选：消息推送

| 变量名 | 说明 |
| --- | --- |
| `WXPUSHER_APP_TOKEN` | WxPusher 应用令牌 |
| `WXPUSHER_UID` | WxPusher 用户 UID，多个用 `&` 分隔 |
| `TELEGRAM_BOT_TOKEN` | Telegram 机器人 Token |
| `TELEGRAM_CHAT_ID` | Telegram Chat ID，多个用 `&` 分隔 |

* 只配了 Telegram 就只发 Telegram，只配了 WxPusher 就只发 WxPusher；都没配则仅打印日志，不影响签到。
* Telegram 推送内容为纯文本汇总，例如：

```
⛅️ 天翼云盘签到汇总

签到结果：✅ +70M
```

（多账号之间用 `---` 分隔；签到结果为 `✅ +xxM` 新签到成功、`⏳ 已签到+xxM` 今日已签、`❌ 登录失败` 或 `❌ 操作异常：...`。）

---

## 4. 创建定时任务

1. 青龙面板左侧点击 **定时任务** → **新建任务**。
2. **名称**：`天翼云盘签到`。
3. **命令/脚本**：`tianyiyun.py`（脚本放在默认 scripts 目录时直接填文件名）。
4. **定时规则**：`30 4 * * *`（每天凌晨 4:30 运行一次）。
5. 保存后可先点 **运行** 手动验证一次。

---

## 5. 运行日志示例

正常：

```
=============== 天翼云盘签到开始 ===============

🔔 处理账号：123456789
🔄 正在执行登录流程...
✅ 登录成功
  ⏳ 已签到+70M
⚠️ 未配置WxPusher，跳过消息推送
✅ Telegram消息推送成功 -> Chat ID: 123456789

✅ 所有账号处理完成！
```

登录失败时（账号密码错误 / 被风控 / 接口变动）：

```
🔄 正在执行登录流程...
❌ 登录错误：账号或密码错误，请重新输入
  ❌ 登录失败
```

或

```
❌ 错误：获取RSA密钥失败
```

---

## 6. 常见问题（FAQ）

**Q1：日志报 `获取RSA密钥失败`？**
2026-12-16 起天翼账号 WAP 登录页升级到 v5.0 引起，旧版脚本从 `login.html` 抓 `j_rsaKey` 的方式失效。请更新到 **2026.12.29 及之后** 的 `tianyiyun.py`（本仓库版本已修复：改用 `encryptConf.do` 动态取公钥 + `loginSubmit.do` 新参数提交）。

**Q2：提示登录错误 / “设备ID不存在” / 需要二次设备校验？**
这是天翼云的设备锁拦截，去 <https://e.dlife.cn/user/index.do> 登录，默认显示【个人信息】，点左侧【账号安全】，**关闭【设备锁】** 即可。

**Q3：出现图形验证码 / 滑块验证 / 频繁要求验证？**
说明触发了天翼风控。可尝试：更换出口 IP（如重启/切换代理节点）后再试，或更换到网页端手动登录并输入验证码一次，再等脚本重试；如果还不行，静默几天不要频繁尝试。青龙日志若出现 `请完成下列验证后继续`（result=-1101）即属于此类。

**Q4：提示 `账号或密码错误` 但密码没错？**
先确认环境变量里密码没有多余空格或特殊字符被转义；再确认账号未开启设备锁、未被风控。多账号时 `ty_username` 与 `ty_password` 必须按 `&` 顺序一一对应。

**Q5：推送没收到？**
检查对应环境变量是否配置、Token/Chat ID 是否正确；未配置时日志会打印 `⚠️ 未配置WxPusher/Telegram，跳过消息推送`。脚本只在每个账号都处理完后发送一次汇总推送。

**Q6：依赖 `rsa` 缺失报 `ModuleNotFoundError: No module named 'rsa'`？**
按上面第 2 步在 Python3 依赖中安装 `rsa`。

---

## 7. 脚本工作流程简述

1. 请求 `m.cloud.189.cn` 的登录引导页，拿到 `autoLogin` 地址；
2. 跟随跳转拿到 `index.html` 参数，`POST appConf.do` 获取 `lt`、`returnUrl`、`paramId`、`reqId` 等；
3. `GET login.html` 初始化登录会话 Cookie；
4. `POST encryptConf.do`（`appId=cloud`）获取 `pre` 和 RSA 公钥，对账号、密码加密；
5. 通过 `loginSubmit.do`（JSONP GET）提交登录，拿到 `toUrl` 并跟随以建立云盘会话；
6. 调用 `api.cloud.189.cn/mkt/userSign.action` 执行每日签到；
7. 汇总结果并推送到 Telegram / WxPusher。

---

## 安全提示

* 账号密码保存在青龙环境变量中，请为青龙面板设置强密码、不要暴露在公网无鉴权访问。
* 日志中的手机号已做中段脱敏处理，但环境变量与数据库（`/ql/data/db/database.sqlite`）里仍是明文，注意服务器与备份文件的访问权限。
* 签到脚本仅供个人学习与自用，频繁登录可能触发风控，请保持每天一次的合理频率。
