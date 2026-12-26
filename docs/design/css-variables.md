# KongPilot 视觉变量（Indigo-Violet SaaS）

当前实现遵循现代浅色/深色 SaaS 工作台方向：浅灰白画布、纯白/深石墨实体侧栏与面板、柔和阴影与胶囊式标签，靛蓝紫仅用于主操作与选中态；全部文字与状态色满足 WCAG 2.1 AA ≥ 4.5:1 对比度（见 [无障碍与对比度规范](../reference/accessibility.md)，`python3 scripts/verification/contrast-check.py` 校验 192 项 `OK` / 0 `FAIL`）。

源码真值：[Ant Design 主题](../../packages/contracts/src/pilot-theme.ts)、[CSS 变量与组件样式](../../packages/contracts/src/pilot-appearance.css)、[线性图标](../../packages/contracts/src/PilotIcon.tsx)。

## 核心色板

| 语义变量 | 浅色 (`light`) | 深色 (`dark`) |
| --- | --- | --- |
| 画布 (`canvas`) | `#F6F7FB` | `#0F1420` |
| 侧栏 / 卡片面板 (`panel` / `surface`) | `#FFFFFF` | `#171E2E` |
| 柔和底 / 标签 (`soft`) | `#F1F3F9` | `#1F273B` |
| 选中态 (`selected`) | `#EEF0FF` | `#232A4A` |
| 主标题 (`text`) | `#0F1729` | `#EEF1F8` |
| 正文 (`body`) | `#475069` | `#CCD2E0` |
| 辅助文字 (`muted`) | `#5A637D` | `#A2ABC0` |
| 主操作 / 链接 (`primary`) | `#4F46E5`（浅色按钮渐变至 `#6554F0`） | `#9AA3FF`（实色，配深色文字 `#0F1420`） |
| 导航选中文字 (`nav-active`) | `#4338CA` | `#B8BFFF` |
| 成功 (`success`) | `#0B7A3D`（底 `#E8F7EE`） | `#5FD196`（底 `#142921`） |
| 警告 (`warning`) | `#8D5B08`（底 `#FDF4E3`） | `#E6B95C`（底 `#2B2315`） |
| 危险 (`danger`) | `#B42318`（底 `#FDECEB`） | `#F49797`（底 `#2F1B20`） |
| 边框 (`border` / `borderSecondary`) | `#E6E9F0` / `#EEF0F6` | `rgba(255,255,255,0.09)` / `rgba(255,255,255,0.06)` |

## 排版与圆角

- 字体栈：`Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', sans-serif`（优先系统字体，不引入外部字体下载）。
- 圆角：`borderRadius: 10px`、`borderRadiusLG: 14px`、标签胶囊 `999px`。
- 表格时间列使用 `font-variant-numeric: tabular-nums` 等宽数字，防止刷新时列宽抖动。
