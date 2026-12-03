import { theme, type ThemeConfig } from 'antd';

export const SYSTEM_FONT_STACK =
    "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Hiragino Sans GB', 'Microsoft YaHei', Roboto, 'Helvetica Neue', Arial, sans-serif";

export const consoleTheme: ThemeConfig = {
    algorithm: theme.defaultAlgorithm,
    token: {
        colorPrimary: '#0ea5e9',
        borderRadius: 8,
        colorBgContainer: '#ffffff',
        colorBgElevated: '#ffffff',
        colorBgLayout: '#f8fafc',
        colorBorder: '#e2e8f0',
        colorText: '#1e293b',
        colorTextSecondary: '#64748b',
        fontFamily: SYSTEM_FONT_STACK,
    },
    components: {
        Menu: {
            itemBg: 'transparent',
            itemSelectedBg: '#e0f2fe',
            itemSelectedColor: '#0284c7',
            itemHoverBg: '#f1f5f9',
            subMenuItemBg: 'transparent',
        },
        Button: {
            primaryShadow: '0 4px 14px 0 rgba(14, 165, 233, 0.25)',
        },
        Card: {
            boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.04), 0 1px 2px -1px rgba(0, 0, 0, 0.04)',
        },
    },
};
