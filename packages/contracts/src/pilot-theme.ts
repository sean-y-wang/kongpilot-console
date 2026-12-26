import { theme as antTheme, type ThemeConfig } from 'antd';
import type { AppearanceMode } from './appearance-model';

export const PILOT_ACCENT = { light: '#4F46E5', dark: '#9AA3FF' } as const;
const fontFamily = "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', sans-serif";

/** Modern light SaaS palette aligned with internal workbench conventions. */
export const PILOT_THEME: ThemeConfig = {
  token: {
    colorPrimary: PILOT_ACCENT.light, colorInfo: PILOT_ACCENT.light,
    colorSuccess: '#0B7A3D', colorWarning: '#8D5B08', colorError: '#B42318',
    colorText: '#475069', colorTextSecondary: '#5A637D', colorTextTertiary: '#5A637D',
    colorTextDescription: '#5A637D', colorBorder: '#E6E9F0',
    colorBorderSecondary: '#EEF0F6', colorBgLayout: '#F6F7FB',
    colorBgContainer: '#FFFFFF', borderRadius: 10, borderRadiusLG: 14, fontSize: 14, lineHeight: 1.6, fontFamily,
  },
};

export function pilotTheme(mode: AppearanceMode): ThemeConfig {
  const dark = mode === 'dark';
  const primary = PILOT_ACCENT[mode];
  const hover = dark ? '#B8BFFF' : '#3F37C9';
  const body = dark ? '#CCD2E0' : '#475069';
  const muted = dark ? '#A2ABC0' : '#5A637D';
  // WCAG AA: every text token >= 4.5:1 on canvas, panel and soft (docs/reference/accessibility.md).
  const status = dark ? { colorSuccess: '#5FD196', colorWarning: '#E6B95C', colorError: '#F49797' } : {};
  // Soft tinted notices with crisp borders and body-colored text.
  const notices = dark
    ? { colorInfoBg: '#1D2340', colorInfoBorder: '#38427A', colorSuccessBg: '#142921', colorSuccessBorder: '#265943', colorWarningBg: '#2B2315', colorWarningBorder: '#5E4A22', colorErrorBg: '#2F1B20', colorErrorBorder: '#6A3640' }
    : { colorInfoBg: '#EEF0FF', colorInfoBorder: '#CFD4FB', colorSuccessBg: '#E8F7EE', colorSuccessBorder: '#C6EAD6', colorWarningBg: '#FDF4E3', colorWarningBorder: '#F2D9A0', colorErrorBg: '#FDECEB', colorErrorBorder: '#F6C9C5' };
  const selected = dark ? '#232A4A' : '#EEF0FF';
  const border = dark ? 'rgba(255,255,255,0.09)' : '#E6E9F0';
  const borderSecondary = dark ? 'rgba(255,255,255,0.06)' : '#EEF0F6';
  const soft = dark ? '#1F273B' : '#F1F3F9';
  const panel = dark ? '#171E2E' : '#FFFFFF';
  return {
    algorithm: dark ? antTheme.darkAlgorithm : antTheme.defaultAlgorithm,
    token: {
      ...PILOT_THEME.token, ...status, ...notices,
      colorPrimary: primary, colorPrimaryHover: hover, colorInfo: primary,
      colorText: body, colorTextSecondary: muted, colorTextTertiary: muted, colorTextDescription: muted,
      colorTextLightSolid: dark ? '#0F1420' : '#FFFFFF',
      colorBorder: border, colorBorderSecondary: borderSecondary,
      colorBgLayout: dark ? '#0F1420' : '#F6F7FB', colorBgContainer: panel,
      colorBgElevated: dark ? '#1C2438' : '#FFFFFF', colorLink: primary, colorLinkHover: hover,
    },
    components: {
      Layout: { headerBg: panel, siderBg: panel, bodyBg: 'transparent' },
      Menu: {
        itemBg: 'transparent', subMenuItemBg: 'transparent', itemBorderRadius: 10,
        itemSelectedBg: selected,
        itemSelectedColor: dark ? '#B8BFFF' : '#4338CA', itemColor: body,
        itemHoverBg: soft, itemDisabledColor: muted,
        darkItemBg: 'transparent', darkSubMenuItemBg: 'transparent', darkItemColor: body,
        darkItemSelectedBg: selected, darkItemSelectedColor: '#B8BFFF', darkItemHoverBg: soft,
      },
      Table: {
        headerBg: dark ? '#1B2336' : '#F8F9FC', headerColor: muted,
        rowHoverBg: dark ? '#1C2538' : '#FAFBFF',
        borderColor: borderSecondary, headerSplitColor: 'transparent',
      },
      Card: {
        boxShadowTertiary: dark
          ? '0 1px 2px rgba(0,0,0,0.28), 0 8px 24px rgba(0,0,0,0.32)'
          : '0 1px 2px rgba(16,24,40,0.04), 0 8px 24px rgba(16,24,40,0.06)',
      },
      Button: { primaryShadow: 'none', defaultShadow: 'none', primaryColor: dark ? '#0F1420' : '#FFFFFF' },
      Input: { activeBorderColor: primary, hoverBorderColor: hover, activeShadow: dark ? '0 0 0 4px rgba(154,163,255,0.18)' : '0 0 0 4px rgba(79,70,229,0.12)' },
      Select: { activeBorderColor: primary, hoverBorderColor: hover, activeOutlineColor: 'transparent' },
      Tag: { defaultBg: soft, defaultColor: muted, borderRadiusSM: 999 },
      Alert: { withDescriptionPadding: '14px 16px' },
    },
  };
}
