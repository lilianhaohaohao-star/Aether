# Fork 的公开 iOS 未签名构建

`Build Public iOS Unsigned IPA` 是给公开 Fork 使用的手动 GitHub Actions
工作流。它不申请维护者的私有仓库、GitHub App、Apple 证书或访问令牌，
只编译当前仓库能够公开获取的运行时。

上游内部的 `Build iOS` 工作流仍由 `AetherKiri/Aether` 使用；Fork 中该
工作流会跳过 iOS job，避免误触发私有组件下载。

## 构建模式

手动触发时提供两个输入：

- `package_mode=sideload`：推荐的首次构建。保留应用本体和 Files 文件
  共享，但不生成 `AetherGameImport.appex`，也不加入该扩展使用的 App
  Group 与 iCloud 声明，以减少第三方重签时的受限 entitlement。
- `package_mode=full`：保留 `AetherGameImport.appex` 与项目原生打包行为，
  适合检查完整产物或由具备相应能力的签名账号处理。

`bundle_id` 必须是你自己的小写反向域名标识，例如
`io.github.yourname.aether`。工作流拒绝复用上游生产标识
`com.liuyu.aether.aether`，并在生成 Xcode 工程后清除上游 Team ID。
`full` 模式的扩展会自动使用 `<bundle_id>.GameImport`。

## 启动云端构建

1. 把改动提交并推送到自己的 Fork，等待 GitHub 显示新工作流。
2. 打开 Fork 的 **Actions**。
3. 选择 **Build Public iOS Unsigned IPA**。
4. 选择 **Run workflow**、要构建的分支和 `package_mode`。
5. 填写自己的 `bundle_id` 后运行。

工作流使用 GitHub 托管的 `xcode-27` ARM64 Runner，并现场验证
Xcode 27.1。Release 构建执行项目实际支持的入口：

```bash
./build.sh ios release --jobs=4 --package-ipa
```

公开构建显式关闭 `AetherInternal`、SoftPal、NeXAS、WA2 与 QLIE。
其余公开运行时沿用项目默认设置；N2System、RFVP、Flash 等仍会按其
真实依赖构建，因此第一次冷缓存运行可能较慢。

## 下载 IPA

成功后，在本次运行页面底部的 **Artifacts** 下载：

```text
ios-public-sideload-unsigned-ipa
```

或：

```text
ios-public-full-unsigned-ipa
```

Artifact 是 GitHub 的下载容器，解开后得到：

```text
Aether-Release-Unsigned.ipa
```

失败时可下载 `ios-public-<mode>-failure-log` 查看编译器错误。vcpkg
文件缓存不依赖 GitHub Packages；默认分支上的成功或构建后失败运行会
尽量保存已经生成的依赖，方便重试。

## 自动验证的含义

上传前，`.github/scripts/audit-ios-unsigned-ipa.py` 会检查：

- ZIP 完整且 IPA 顶层为 `Payload/Aether.app/`；
- 主程序为 `arm64`；嵌入的 Framework 和 dylib 也是 `arm64`；
- `Info.plist`、Bundle ID、最低 iOS 16.0 和 `iphoneos` 平台；
- `otool -L` 中系统库与包内 `@rpath` 依赖能够解析；
- 主应用没有签名标记；
- `sideload` 模式没有 GameImport 扩展和受限 Info 键；
- `full` 模式存在 Bundle ID 匹配且为 `arm64` 的 GameImport 扩展。

这些检查证明构建与打包结构，不证明真机运行或 Sideloadly 一定接受。

## 使用 Sideloadly

1. 在 Windows 安装并打开 Sideloadly，用数据线连接 iPhone。
2. 把解压得到的 `Aether-Release-Unsigned.ipa` 拖入 IPA 栏。
3. 输入自己的 Apple ID，并确认使用构建时填写的 Fork Bundle ID。
4. 开始签名安装；若系统要求，在 iPhone 上信任对应开发者描述文件。
5. 首次启动后检查应用是否进入主界面，再测试一个公开引擎的导入。

免费 Apple ID 对扩展、App Group、iCloud 和其他能力有限制，所以应先
尝试 `sideload` 模式。自动构建无法代替这一步真机验证；不要上传
Apple ID 密码、证书或描述文件到仓库。

## 已知功能边界

- 私有高级运行时不会出现在公开 Fork 构建中。
- N2System 的 iOS 路径在上游文档中注明为编译验证，未完成真机验证。
- `sideload` 模式省略系统分享菜单使用的 GameImport 扩展；应用本体、
  引擎和 Files 文件共享不受影响，但依赖 App Group/iCloud 容器的
  跨应用导入与云同步不保证可用。
- 本工作流只生成未签名 IPA，不进行 App Store 上传或分发签名。
