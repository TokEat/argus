import React from 'react';
import { createBrowserRouter, RouterProvider } from 'react-router-dom';
import { ConfigProvider, App as AntApp } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import routes from './routes';
import { GlobalAIProvider } from './contexts/GlobalAIContext';
import { consoleTheme } from './constants/theme';

const router = createBrowserRouter(routes);

const App: React.FC = () => {
    return (
        <ConfigProvider locale={zhCN} theme={consoleTheme}>
            <GlobalAIProvider>
                <AntApp>
                    <RouterProvider router={router} />
                </AntApp>
            </GlobalAIProvider>
        </ConfigProvider>
    );
};

export default App;
