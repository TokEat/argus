import React, { Suspense, lazy } from 'react';
import { Navigate } from 'react-router-dom';
import type { RouteObject } from 'react-router-dom';
import { Spin } from 'antd';
import {
    DashboardOutlined,
    ClusterOutlined,
    CloudOutlined,
    RocketOutlined,
    SettingOutlined,
    BugOutlined,
    ScanOutlined,
    ApartmentOutlined,
    BuildOutlined,
    TeamOutlined,
    SafetyOutlined,
    KeyOutlined,
    ApiOutlined,
    DatabaseOutlined,
    ProfileOutlined,
    ProjectOutlined,
    RobotOutlined,
    ThunderboltOutlined,
    FileTextOutlined,
    GlobalOutlined,
} from '@ant-design/icons';
import BasicLayout from './layouts/BasicLayout';
import Login from './pages/Login';
import { canAccessRole, getCurrentUserRole } from './utils/auth';
import type { UserRole } from './utils/auth';

const Dashboard = lazy(() => import('./pages/Dashboard'));
const NodeManagement = lazy(() => import('./pages/NodeManagement'));
const CloudManagement = lazy(() => import('./pages/CloudManagement'));
const TaskManagement = lazy(() => import('./pages/TaskManagement'));
const TaskResults = lazy(() => import('./pages/TaskResults'));
const ProfilesView = lazy(() => import('./pages/ProfilesView'));
const ProjectManagement = lazy(() => import('./pages/ProjectManagement'));
const ProjectData = lazy(() => import('./pages/ProjectData'));
const AssetDiscovery = lazy(() => import('./pages/AssetDiscovery'));
const ConfigLayout = lazy(() => import('./pages/config/ConfigLayout'));
const PocConfig = lazy(() => import('./pages/config/PocConfig'));
const ProductRulesConfig = lazy(() => import('./pages/config/ProductRulesConfig'));
const ExploitConfig = lazy(() => import('./pages/config/ExploitConfig'));
const DebugConfig = lazy(() => import('./pages/config/DebugConfig'));
const ClientBuild = lazy(() => import('./pages/ClientBuild'));
const UserManagement = lazy(() => import('./pages/UserManagement'));
const RoleManagement = lazy(() => import('./pages/RoleManagement'));
const AgentLogs = lazy(() => import('./pages/AgentLogs'));
const ApiKeysConfig = lazy(() => import('./pages/ApiKeysConfig'));
const AIConfig = lazy(() => import('./pages/AIConfig'));
const McpManagement = lazy(() => import('./pages/McpManagement'));

const RouteFallback: React.FC = () => (
    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: 280 }}>
        <Spin size="large" />
    </div>
);

const withSuspense = (node: React.ReactNode): React.ReactNode => (
    <Suspense fallback={<RouteFallback />}>{node}</Suspense>
);

export interface RouteConfig {
    path: string;
    name: string;
    icon?: React.ReactNode;
    element?: React.ReactNode;
    children?: RouteConfig[];
    hideInMenu?: boolean;
    minRole?: UserRole;
}

const RoleGate: React.FC<{ minRole?: UserRole; children: React.ReactNode }> = ({ minRole = 'viewer', children }) => {
    const currentRole = getCurrentUserRole();
    if (!canAccessRole(minRole, currentRole)) {
        return <Navigate to="/dashboard" replace />;
    }
    return <>{children}</>;
};

export const menuRoutes: RouteConfig[] = [
    {
        path: '/dashboard',
        name: '首页',
        icon: <DashboardOutlined />,
        element: withSuspense(<Dashboard />),
        minRole: 'viewer',
    },
    {
        path: '/nodes',
        name: '节点管理',
        icon: <ClusterOutlined />,
        element: withSuspense(<NodeManagement />),
        minRole: 'viewer',
    },
    {
        path: '/agent-logs',
        name: 'Agent 日志',
        icon: <FileTextOutlined />,
        element: withSuspense(<AgentLogs />),
        minRole: 'viewer',
    },
    {
        path: '/projects',
        name: '项目管理',
        icon: <ProjectOutlined />,
        element: withSuspense(<ProjectManagement />),
        minRole: 'viewer',
    },
    {
        path: '/projects/:projectId/data',
        name: '项目数据',
        icon: <DatabaseOutlined />,
        element: withSuspense(<ProjectData />),
        hideInMenu: true,
        minRole: 'viewer',
    },
    {
        path: '/asset-discovery',
        name: '资产测绘',
        icon: <GlobalOutlined />,
        element: withSuspense(<AssetDiscovery />),
        minRole: 'viewer',
    },
    {
        path: '/tasks',
        name: '任务管理',
        icon: <RocketOutlined />,
        element: withSuspense(<TaskManagement />),
        minRole: 'viewer',
    },
    {
        path: '/tasks/:taskId/results',
        name: '任务结果',
        icon: <RocketOutlined />,
        element: withSuspense(<TaskResults />),
        hideInMenu: true,
        minRole: 'viewer',
    },
    {
        path: '/profiles',
        name: '融合画像',
        icon: <ProfileOutlined />,
        element: withSuspense(<ProfilesView />),
        minRole: 'viewer',
    },
    {
        path: '/config/workflow',
        name: '弹药库管理',
        icon: <DatabaseOutlined />,
        minRole: 'admin',
    },
    {
        path: '/config',
        name: '弹药库管理',
        icon: <DatabaseOutlined />,
        hideInMenu: true,
        minRole: 'admin',
        children: [
            {
                path: '/config/workflow',
                name: 'Workflow 编排',
                icon: <ApartmentOutlined />,
                element: withSuspense(<ConfigLayout><ProductRulesConfig /></ConfigLayout>),
                hideInMenu: true,
                minRole: 'admin',
            },
            {
                path: '/config/poc',
                name: 'POC 弹药库',
                icon: <BugOutlined />,
                element: withSuspense(<ConfigLayout><PocConfig /></ConfigLayout>),
                hideInMenu: true,
                minRole: 'admin',
            },
            {
                path: '/config/active-finger',
                name: '指纹弹药库',
                icon: <ScanOutlined />,
                element: withSuspense(<ConfigLayout><ProductRulesConfig /></ConfigLayout>),
                hideInMenu: true,
                minRole: 'admin',
            },
            {
                path: '/config/dir',
                name: 'Dir 探测规则',
                icon: <ScanOutlined />,
                element: withSuspense(<ConfigLayout><ProductRulesConfig /></ConfigLayout>),
                hideInMenu: true,
                minRole: 'admin',
            },
            {
                path: '/config/behavior-probe',
                name: '行为探针',
                icon: <ScanOutlined />,
                element: withSuspense(<ConfigLayout><ProductRulesConfig /></ConfigLayout>),
                hideInMenu: true,
                minRole: 'admin',
            },
            {
                path: '/config/exploit',
                name: 'EXP 验证库',
                icon: <ThunderboltOutlined />,
                element: withSuspense(<ConfigLayout><ExploitConfig /></ConfigLayout>),
                hideInMenu: true,
                minRole: 'admin',
            },
            {
                path: '/config/debug',
                name: '调试',
                icon: <RobotOutlined />,
                element: withSuspense(<ConfigLayout><DebugConfig /></ConfigLayout>),
                hideInMenu: true,
                minRole: 'admin',
            },
        ],
    },
    {
        path: '/cloud',
        name: '实例配置',
        icon: <CloudOutlined />,
        element: withSuspense(<CloudManagement />),
        minRole: 'operator',
    },
    {
        path: '/client-build',
        name: '客户端生成',
        icon: <BuildOutlined />,
        element: withSuspense(<ClientBuild />),
        minRole: 'admin',
    },
    {
        path: '/system',
        name: '系统管理',
        icon: <SettingOutlined />,
        minRole: 'operator',
        children: [
            {
                path: '/users',
                name: '用户管理',
                icon: <TeamOutlined />,
                element: withSuspense(<UserManagement />),
                minRole: 'admin',
            },
            {
                path: '/roles',
                name: '角色管理',
                icon: <SafetyOutlined />,
                element: withSuspense(<RoleManagement />),
                minRole: 'admin',
            },
            {
                path: '/api-keys',
                name: 'API 密钥',
                icon: <KeyOutlined />,
                element: withSuspense(<ApiKeysConfig />),
                minRole: 'admin',
            },
            {
                path: '/mcp-admin',
                name: 'MCP 管理',
                icon: <ApiOutlined />,
                element: withSuspense(<McpManagement />),
                minRole: 'admin',
            },
            {
                path: '/ai-config',
                name: 'AI 配置',
                icon: <RobotOutlined />,
                element: withSuspense(<AIConfig />),
                minRole: 'operator',
            },
        ],
    },
];

function convertToRouteObjects(routes: RouteConfig[]): RouteObject[] {
    return routes.flatMap((route) => {
        const result: RouteObject[] = [];
        if (route.element) {
            result.push({
                path: route.path,
                element: <RoleGate minRole={route.minRole}>{route.element}</RoleGate>,
            });
        }
        if (route.children) {
            result.push(...convertToRouteObjects(route.children));
        }
        return result;
    });
}

export const routes: RouteObject[] = [
    {
        path: '/login',
        element: <Login />,
    },
    {
        path: '/',
        element: <BasicLayout />,
        children: [
            {
                index: true,
                element: withSuspense(<Dashboard />),
            },
            ...convertToRouteObjects(menuRoutes),
        ],
    },
];

export default routes;
