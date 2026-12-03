import { act, cleanup, screen } from '@testing-library/react';
import { message } from 'antd';
import { afterEach, describe, expect, it } from 'vitest';
import './react19AntdPatch';

// React 19 下 antd v5 静态方法默认渲染链路会静默失效（toast 不渲染、
// 请求无反馈），此处保证补丁挂载后静态 message 真实可见。
describe('react19AntdPatch', () => {
    afterEach(cleanup);

    it('static message renders a visible toast', async () => {
        act(() => {
            message.info('连通性测试通过');
        });
        expect(await screen.findByText('连通性测试通过', {}, { timeout: 3000 })).toBeInTheDocument();

        // destroy 会在 patched createRoot 上排队更新与延迟 unmount；必须在 act 内
        // 排空，否则 React Scheduler 任务可能在 jsdom 环境销毁后才执行，
        // 触发 "window is not defined" 未捕获异常。
        // jsdom 不触发 transitionend，toast 会停在 leave 动画态，因此断言进入
        // leave 而不是等待节点移除。
        await act(async () => {
            message.destroy();
            await new Promise((resolve) => setTimeout(resolve, 0));
        });
        expect(document.querySelector('.ant-message-move-up-leave')).not.toBeNull();
    });
});
