import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { App, Form } from 'antd';
import {
    cancelExpRun,
    createExp,
    createExpAsset,
    createExpRevision,
    deleteExpAsset,
    deprecateExp,
    getExpRun,
    getExpSealedPackage,
    getNodes,
    inspectExpDraft,
    listExpAssets,
    listExpRevisions,
    listExpRuns,
    listExps,
    listExpTestCases,
    publishExpRevision,
    runExpRevision,
    setExpActiveRevision,
    testExpDraft,
    validateExpDraft,
} from '../../services/api';
import {
    buildLocalExpFixture,
    computeSuggestedNetworkTargets,
    DEFAULT_SOURCE,
    editableTestCase,
    editorSource,
    errorMessage,
    jsonText,
    NETWORK_CALL_PATTERN,
    packageFingerprint,
    presentNetworkTargets,
} from './expStudioUtils';

export function useExpStudioWorkspace() {
    const { message } = App.useApp();
    const [loading, setLoading] = useState(false);
    const [exps, setExps] = useState<API.Exp[]>([]);
    const [selectedExpID, setSelectedExpID] = useState('');
    const [revisions, setRevisions] = useState<API.ExpRevision[]>([]);
    const [selectedRevision, setSelectedRevision] = useState<number>();
    const [source, setSource] = useState(DEFAULT_SOURCE);
    const [boundDraftFingerprint, setBoundDraftFingerprint] = useState('');
    const [revisionLoaded, setRevisionLoaded] = useState(false);
    const [workspaceLoading, setWorkspaceLoading] = useState(false);
    const [workspaceContentVersion, setWorkspaceContentVersion] = useState(0);
    const [dependencies, setDependencies] = useState<API.ExpDependencyRef[]>([]);
    const [assetRefs, setAssetRefs] = useState<API.ExpAssetRef[]>([]);
    const [dependencyRevisions, setDependencyRevisions] = useState<Record<string, API.ExpRevision[]>>({});
    const [params, setParams] = useState<Record<string, unknown>>({});
    const [fixtures, setFixtures] = useState<API.ExpTestCase[]>([]);
    const [runs, setRuns] = useState<API.ExpRun[]>([]);
    const [assets, setAssets] = useState<API.ExpAsset[]>([]);
    const [agents, setAgents] = useState<API.AgentNode[]>([]);
    const [result, setResult] = useState<unknown>(null);
    const [liveInspection, setLiveInspection] = useState<API.ExpInspection>();
    const [previewError, setPreviewError] = useState('');
    const [previewing, setPreviewing] = useState(false);
    const [testReceipt, setTestReceipt] = useState('');
    const inspectSequence = useRef(0);
    const revisionSequence = useRef(0);
    const workspaceSequence = useRef(0);
    const [networkTargets, setNetworkTargets] = useState<string[]>([]);
    const [egressMode, setEgressMode] = useState<API.ExpEgress['mode']>('disabled');
    const [socks5Proxy, setSocks5Proxy] = useState('');
    const [agentID, setAgentID] = useState('');
    const [riskConfirmed, setRiskConfirmed] = useState(false);
    const [timeoutMS, setTimeoutMS] = useState(15000);
    const [createOpen, setCreateOpen] = useState(false);
    const [fixtureOpen, setFixtureOpen] = useState(false);
    const [assetOpen, setAssetOpen] = useState(false);
    const [libraryOpen, setLibraryOpen] = useState(true);
    const [createParentID, setCreateParentID] = useState('');
    const [workspaceTab, setWorkspaceTab] = useState('source');
    const [fixtureProtocol, setFixtureProtocol] = useState<'none' | 'http' | 'tcp'>('none');
    const [createForm] = Form.useForm<API.CreateExpRequest>();
    const [fixtureForm] = Form.useForm();
    const [assetForm] = Form.useForm<API.CreateExpAssetRequest>();

    const selectedExp = useMemo(
        () => exps.find((item) => item.id === selectedExpID),
        [exps, selectedExpID],
    );
    const familyRoot = useMemo(
        () => (selectedExp?.parent_exp_id ? exps.find((item) => item.id === selectedExp.parent_exp_id) : selectedExp),
        [exps, selectedExp],
    );
    const familyVariants = useMemo(
        () => (familyRoot ? exps.filter((item) => item.parent_exp_id === familyRoot.id) : []),
        [exps, familyRoot],
    );
    const revision = useMemo(
        () => revisions.find((item) => item.revision === selectedRevision),
        [revisions, selectedRevision],
    );
    const selectedAgent = useMemo(
        () => agents.find((item) => item.AgentID === agentID),
        [agentID, agents],
    );
    const egressOnlineAgents = useMemo(
        () => agents.filter((item) => item.EgressOnline),
        [agents],
    );
    const draftTestCases = useMemo<API.ExpTestCaseInput[]>(() => fixtures.map(editableTestCase), [fixtures]);
    const draftPackage = useMemo<API.ExpDraftPackage>(() => ({
        source,
        dependencies,
        assets: assetRefs,
        test_cases: draftTestCases,
    }), [assetRefs, dependencies, draftTestCases, source]);
    const draftFingerprint = useMemo(() => jsonText(draftPackage), [draftPackage]);
    const dirty = Boolean(revision && revisionLoaded && draftFingerprint !== boundDraftFingerprint);
    const unsavedDraft = !revision || dirty;
    const previewParameters = useMemo(
        () => liveInspection?.parameters || revision?.cli_schema || [],
        [liveInspection?.parameters, revision?.cli_schema],
    );
    const requiresNetworkEgress = useMemo(() => NETWORK_CALL_PATTERN.test(source), [source]);
    const suggestedNetworkTargets = useMemo(
        () => computeSuggestedNetworkTargets(previewParameters, params, source),
        [params, previewParameters, source],
    );
    const presentedNetworkTargets = useMemo(
        () => presentNetworkTargets(previewParameters, params, networkTargets),
        [networkTargets, params, previewParameters],
    );

    const loadExps = useCallback(async () => {
        const response = await listExps({ page_size: 200 });
        setExps(response.items || []);
        setSelectedExpID((current) => current || response.items?.[0]?.id || '');
    }, []);

    const loadAssets = useCallback(async () => {
        const response = await listExpAssets();
        setAssets(response.items || []);
    }, []);

    const loadRevisions = useCallback(async (expID: string) => {
        const sequence = ++revisionSequence.current;
        if (!expID) {
            setRevisions([]);
            setSelectedRevision(undefined);
            return;
        }
        let response: Awaited<ReturnType<typeof listExpRevisions>>;
        try {
            response = await listExpRevisions(expID);
        } catch (error) {
            if (revisionSequence.current !== sequence) return;
            throw error;
        }
        if (revisionSequence.current !== sequence) return;
        const items = response.items || [];
        setRevisions(items);
        setSelectedRevision((current) => {
            if (current && items.some((item) => item.revision === current)) return current;
            const active = exps.find((item) => item.id === expID)?.active_revision;
            return active && items.some((item) => item.revision === active)
                ? active
                : items[0]?.revision;
        });
        if (!items.length) {
            setSource(DEFAULT_SOURCE);
            setDependencies([]);
            setAssetRefs([]);
            setFixtures([]);
            setRuns([]);
            setBoundDraftFingerprint('');
            setRevisionLoaded(false);
            setWorkspaceLoading(false);
            setWorkspaceContentVersion((current) => current + 1);
        }
    }, [exps]);

    const selectExp = useCallback((expID: string) => {
        if (expID === selectedExpID) return;
        revisionSequence.current += 1;
        workspaceSequence.current += 1;
        inspectSequence.current += 1;
        setSelectedRevision(undefined);
        setRevisions([]);
        setRevisionLoaded(false);
        setTestReceipt('');
        setWorkspaceLoading(true);
        setSelectedExpID(expID);
    }, [selectedExpID]);

    const openExp = useCallback((expID: string) => {
        selectExp(expID);
        setLibraryOpen(false);
    }, [selectExp]);

    const openCreateEXP = useCallback((parent?: API.Exp) => {
        setCreateParentID(parent?.id || '');
        createForm.resetFields();
        createForm.setFieldsValue(parent ? {
            product_name: parent.product_name || '未分类',
            parent_exp_id: parent.id,
            risk_level: parent.risk_level,
        } : { risk_level: 'high' });
        setCreateOpen(true);
    }, [createForm]);

    const selectRevision = useCallback((revisionNumber: number) => {
        if (revisionNumber === selectedRevision) return;
        workspaceSequence.current += 1;
        inspectSequence.current += 1;
        setRevisionLoaded(false);
        setTestReceipt('');
        setWorkspaceLoading(true);
        setSelectedRevision(revisionNumber);
    }, [selectedRevision]);

    const refreshWorkspace = useCallback(async () => {
        setLoading(true);
        try {
            const [, , nodes] = await Promise.all([loadExps(), loadAssets(), getNodes()]);
            setAgents((nodes || []).filter((node) => node.Status === 'Alive'));
        } catch (error) {
            message.error(errorMessage(error));
        } finally {
            setLoading(false);
        }
    }, [loadAssets, loadExps, message]);

    useEffect(() => {
        void refreshWorkspace();
    }, [refreshWorkspace]);

    useEffect(() => {
        setTestReceipt('');
    }, [draftFingerprint]);

    useEffect(() => {
        if (!selectedExpID || !source.trim()) {
            setLiveInspection(undefined);
            setPreviewError('');
            return;
        }
        const sequence = ++inspectSequence.current;
        setPreviewing(true);
        const timer = window.setTimeout(() => {
            void inspectExpDraft(selectedExpID, { source, dependencies: [], assets: [], test_cases: [] })
                .then((response) => {
                    if (inspectSequence.current !== sequence) return;
                    setLiveInspection(response.inspection);
                    setPreviewError('');
                })
                .catch((error) => {
                    if (inspectSequence.current !== sequence) return;
                    setLiveInspection(undefined);
                    setPreviewError(errorMessage(error));
                })
                .finally(() => {
                    if (inspectSequence.current === sequence) setPreviewing(false);
                });
        }, 350);
        return () => window.clearTimeout(timer);
    }, [selectedExpID, source]);

    useEffect(() => {
        void loadRevisions(selectedExpID).catch((error) => message.error(errorMessage(error)));
    }, [loadRevisions, message, selectedExpID]);

    useEffect(() => {
        setParams({});
        setResult(null);
        setNetworkTargets([]);
        setEgressMode('disabled');
        setSocks5Proxy('');
        setAgentID('');
        setRiskConfirmed(false);
        if (!selectedExpID) {
            setSource(DEFAULT_SOURCE);
            setBoundDraftFingerprint('');
            setRevisionLoaded(false);
            setDependencies([]);
            setAssetRefs([]);
            setFixtures([]);
            setRuns([]);
            setWorkspaceLoading(false);
            return;
        }
        if (!selectedRevision) {
            setWorkspaceLoading(true);
            return;
        }
        const sequence = ++workspaceSequence.current;
        setRevisionLoaded(false);
        setWorkspaceLoading(true);
        Promise.all([
            getExpSealedPackage(selectedExpID, selectedRevision),
            listExpTestCases(selectedExpID, selectedRevision),
            listExpRuns(selectedExpID),
        ]).then(([sealed, testCases, runList]) => {
            if (workspaceSequence.current !== sequence) return;
            const loadedSource = editorSource(sealed.script);
            const loadedDependencies = sealed.dependency_refs || [];
            const loadedAssets = sealed.asset_refs || [];
            const loadedFixtures = testCases.items || [];
            setSource(loadedSource);
            setDependencies(loadedDependencies);
            setAssetRefs(loadedAssets);
            setFixtures(loadedFixtures);
            setRuns(runList.items || []);
            setBoundDraftFingerprint(packageFingerprint(loadedSource, loadedDependencies, loadedAssets, loadedFixtures));
            setRevisionLoaded(true);
            setWorkspaceContentVersion((current) => current + 1);
        }).catch((error) => {
            if (workspaceSequence.current !== sequence) return;
            setSource(DEFAULT_SOURCE);
            setDependencies([]);
            setAssetRefs([]);
            setFixtures([]);
            setRuns([]);
            setBoundDraftFingerprint('');
            setRevisionLoaded(false);
            message.error(errorMessage(error));
        }).finally(() => {
            if (workspaceSequence.current === sequence) setWorkspaceLoading(false);
        });
        return () => {
            if (workspaceSequence.current === sequence) workspaceSequence.current += 1;
        };
    }, [message, selectedExpID, selectedRevision]);

    useEffect(() => {
        void Promise.all(dependencies.map(async (item) => {
            if (dependencyRevisions[item.exp_id]) return;
            const response = await listExpRevisions(item.exp_id);
            setDependencyRevisions((current) => ({ ...current, [item.exp_id]: response.items || [] }));
        }));
    }, [dependencies, dependencyRevisions]);

    const createMetadata = async () => {
        try {
            const values = await createForm.validateFields();
            const parent = createParentID ? exps.find((item) => item.id === createParentID) : undefined;
            const created = await createExp(parent ? {
                ...values,
                product_name: parent.product_name || '未分类',
                parent_exp_id: parent.id,
            } : values);
            setCreateOpen(false);
            setCreateParentID('');
            createForm.resetFields();
            await loadExps();
            openExp(created.id);
            message.success(parent ? '利用分支已创建，可编写独立 Yak 源码' : '漏洞 EXP 已创建，可编写 main.yak');
        } catch (error) {
            if ((error as { errorFields?: unknown }).errorFields) return;
            message.error(errorMessage(error));
        }
    };

    const checkpointDraft = async () => {
        if (!selectedExpID) throw new Error('请先选择 EXP');
        if (revision && revisionLoaded && !dirty) return revision;
        if (!testReceipt) throw new Error('当前内存源码必须先通过 Fixture Test，才能保存为 Revision');
        const expID = selectedExpID;
        const contextGeneration = workspaceSequence.current;
        const created = await createExpRevision(expID, { ...draftPackage, test_receipt: testReceipt });
        if (workspaceSequence.current !== contextGeneration) {
            message.success(`Revision ${created.revision} 已保存；当前已切换到其他工作区`);
            return created;
        }
        setBoundDraftFingerprint(draftFingerprint);
        setRevisionLoaded(true);
        await loadRevisions(expID);
        if (workspaceSequence.current !== contextGeneration) return created;
        setSelectedRevision(created.revision);
        setResult(created);
        setTestReceipt('');
        message.success(`已将测试通过的内存源码保存为 Revision ${created.revision}`);
        return created;
    };

    const createRevision = async () => {
        try {
            await checkpointDraft();
        } catch (error) {
            message.error(errorMessage(error));
        }
    };

    const operateRevision = async (action: 'inspect' | 'validate' | 'publish' | 'activate') => {
        if (!selectedExpID) return;
        const expID = selectedExpID;
        const contextGeneration = workspaceSequence.current;
        setLoading(true);
        try {
            const targetRevision = revision;
            if ((action === 'publish' || action === 'activate') && (!targetRevision || !revisionLoaded || dirty)) {
                throw new Error('发布或切换活动版本前必须先保存工作草稿并完成门禁');
            }
            let response: unknown;
            if (action === 'inspect') response = await inspectExpDraft(expID, draftPackage);
            if (action === 'validate') response = await validateExpDraft(expID, draftPackage);
            if (action === 'publish' && targetRevision) response = await publishExpRevision(expID, targetRevision.revision, targetRevision.source_sha256);
            if (action === 'activate' && targetRevision) response = await setExpActiveRevision(expID, targetRevision.revision);
            if (workspaceSequence.current !== contextGeneration) return;
            setResult(response);
            if (action === 'publish' || action === 'activate') await Promise.all([loadExps(), loadRevisions(expID)]);
            message.success(`${action} 完成`);
        } catch (error) {
            if (workspaceSequence.current !== contextGeneration) return;
            setResult({ error: errorMessage(error) });
            message.error(errorMessage(error));
        } finally {
            setLoading(false);
        }
    };

    const addDependency = async () => {
        const candidate = exps.find((item) => item.id !== selectedExpID && !dependencies.some((dependency) => dependency.exp_id === item.id));
        if (!candidate) { message.info('没有可添加的其他 EXP'); return; }
        const response = await listExpRevisions(candidate.id);
        const options = response.items || [];
        setDependencyRevisions((current) => ({ ...current, [candidate.id]: options }));
        const selected = options[0];
        if (!selected) { message.info('该 EXP 尚无 Revision'); return; }
        setDependencies((current) => [...current, { exp_id: candidate.id, revision: selected.revision, source_sha256: selected.source_sha256 }]);
    };

    const updateDependency = async (index: number, expID: string, revisionNumber?: number) => {
        let options = dependencyRevisions[expID];
        if (!options) {
            const response = await listExpRevisions(expID);
            options = response.items || [];
            setDependencyRevisions((current) => ({ ...current, [expID]: options || [] }));
        }
        const selected = options.find((item) => item.revision === revisionNumber) || options[0];
        if (!selected) return;
        setDependencies((current) => current.map((item, itemIndex) => (
            itemIndex === index ? { exp_id: expID, revision: selected.revision, source_sha256: selected.source_sha256 } : item
        )));
    };

    const selectedAssetKeys = assetRefs.map((item) => `${item.asset_id}:${item.version}`);
    const updateAssetRefs = (keys: string[]) => setAssetRefs(keys.flatMap((key) => {
        const [assetID, versionText] = key.split(':');
        const item = assets.find((asset) => asset.asset_id === assetID && asset.version === Number(versionText));
        return item ? [{ asset_id: item.asset_id, version: item.version, sha256: item.sha256 }] : [];
    }));

    const execute = async (action: API.ExpRunRequest['action']) => {
        if (!selectedExpID) return;
        const expID = selectedExpID;
        const contextGeneration = workspaceSequence.current;
        try {
            if (action === 'test') {
                setLoading(true);
                const tested = await testExpDraft(expID, draftPackage);
                if (workspaceSequence.current !== contextGeneration) return;
                setTestReceipt(tested.test_receipt);
                setResult(tested.runtime_response);
                message.success('当前内存源码已通过 Fixture Test，可以保存为 Revision');
                return;
            }
            if (!riskConfirmed) {
                const reason = 'Debug / Run 前请先勾选“我已确认本次 EXP、出口与授权目标风险”';
                setResult({ status: 'Rejected', error: reason });
                message.warning(reason);
                return;
            }
            if (requiresNetworkEgress && egressMode === 'disabled') {
                const reason = '此 EXP 包含 HTTP/TCP 网络操作，请先选择 direct、SOCKS5 或 Agent 出口';
                setResult({ status: 'Rejected', error: reason });
                message.warning(reason);
                return;
            }
            if (requiresNetworkEgress && networkTargets.length === 0) {
                const reason = '此 EXP 包含 HTTP/TCP 网络操作，请先添加精确网络目标';
                setResult({ status: 'Rejected', error: reason });
                message.warning(reason);
                return;
            }
            if (egressMode === 'agent' && !agentID) {
                const reason = '请选择已建立原生 Egress Tunnel 的在线 Agent';
                setResult({ status: 'Rejected', error: reason });
                message.warning(reason);
                return;
            }
            if (egressMode === 'agent' && !selectedAgent?.EgressOnline) {
                const reason = '所选 Agent 仅扫描在线，原生 Egress Tunnel 未连接，请刷新状态或检查 Agent 与 Gateway 配置';
                setResult({ status: 'Rejected', error: reason });
                message.warning(reason);
                return;
            }
            if (!revision || !revisionLoaded || dirty) {
                throw new Error('Debug / Run 只执行已保存 Revision；请先通过 Fixture Test 并保存当前源码');
            }
            const egress: API.ExpEgress = { mode: egressMode };
            if (egress.mode === 'socks5') egress.socks5_proxy = socks5Proxy;
            if (egress.mode === 'agent') {
                egress.agent_id = agentID;
                egress.risk_confirmed = riskConfirmed;
            }
            setLoading(true);
            const response = await runExpRevision(expID, revision.revision, {
                action,
                source_sha256: revision.source_sha256,
                params,
                timeout_ms: timeoutMS,
                network_targets: networkTargets,
                egress,
                risk_confirmed: riskConfirmed,
            });
            if (workspaceSequence.current !== contextGeneration) return;
            setResult(response);
            const runList = await listExpRuns(expID);
            if (workspaceSequence.current !== contextGeneration) return;
            setRuns(runList.items || []);
            message.success(`${action} 完成`);
        } catch (error) {
            if (workspaceSequence.current !== contextGeneration) return;
            setResult({ error: errorMessage(error) });
            message.error(errorMessage(error));
        } finally {
            setSocks5Proxy('');
            setLoading(false);
        }
    };

    const addFixture = async () => {
        if (!selectedExpID) return;
        try {
            const values = await fixtureForm.validateFields();
            const localFixture = buildLocalExpFixture(selectedExpID, selectedRevision || 0, params, values);
            setFixtures((current) => [...current, localFixture]);
            setFixtureOpen(false);
            fixtureForm.resetFields();
            setFixtureProtocol('none');
            message.success('Fixture 已加入内存草稿；通过测试后与源码一起保存');
        } catch (error) {
            if ((error as { errorFields?: unknown }).errorFields) return;
            message.error(errorMessage(error));
        }
    };

    const addAsset = async () => {
        try {
            const values = await assetForm.validateFields();
            await createExpAsset(values);
            await loadAssets();
            setAssetOpen(false);
            assetForm.resetFields();
            message.success('Asset 不可变版本已保存');
        } catch (error) {
            if ((error as { errorFields?: unknown }).errorFields) return;
            message.error(errorMessage(error));
        }
    };

    const removeAsset = async (assetId: string, version: number) => {
        await deleteExpAsset(assetId, version);
        await loadAssets();
    };

    const deleteEXP = async (item: API.Exp) => {
        try {
            await deprecateExp(item.id);
            await loadExps();
            setLibraryOpen(true);
            setSelectedExpID('');
            setRevisions([]);
            setSelectedRevision(undefined);
            message.success('EXP 已删除；Revision、运行记录与审计已保留');
        } catch (error) {
            message.error(errorMessage(error));
        }
    };

    const showRun = async (runID: string) => {
        try {
            setResult(await getExpRun(runID));
            setWorkspaceTab('run');
        } catch (error) {
            message.error(errorMessage(error));
        }
    };

    const cancelRun = async (runID: string) => {
        try {
            setResult(await cancelExpRun(runID));
            const runList = await listExpRuns(selectedExpID);
            setRuns(runList.items || []);
        } catch (error) {
            message.error(errorMessage(error));
        }
    };

    return {
        loading,
        exps,
        selectedExp,
        selectedExpID,
        familyRoot,
        familyVariants,
        revisions,
        revision,
        selectedRevision,
        source,
        setSource,
        revisionLoaded,
        workspaceLoading,
        workspaceContentVersion,
        dependencies,
        setDependencies,
        dependencyRevisions,
        params,
        setParams,
        fixtures,
        setFixtures,
        runs,
        assets,
        agents,
        egressOnlineAgents,
        result,
        liveInspection,
        previewError,
        previewing,
        testReceipt,
        dirty,
        unsavedDraft,
        previewParameters,
        requiresNetworkEgress,
        networkTargets,
        setNetworkTargets,
        presentedNetworkTargets,
        suggestedNetworkTargets,
        egressMode,
        setEgressMode,
        socks5Proxy,
        setSocks5Proxy,
        agentID,
        setAgentID,
        riskConfirmed,
        setRiskConfirmed,
        timeoutMS,
        setTimeoutMS,
        createOpen,
        setCreateOpen,
        fixtureOpen,
        setFixtureOpen,
        assetOpen,
        setAssetOpen,
        libraryOpen,
        setLibraryOpen,
        createParentID,
        setCreateParentID,
        workspaceTab,
        setWorkspaceTab,
        fixtureProtocol,
        setFixtureProtocol,
        createForm,
        fixtureForm,
        assetForm,
        selectedAssetKeys,
        openExp,
        openCreateEXP,
        selectRevision,
        refreshWorkspace,
        createMetadata,
        createRevision,
        operateRevision,
        addDependency,
        updateDependency,
        updateAssetRefs,
        execute,
        addFixture,
        addAsset,
        removeAsset,
        deleteEXP,
        showRun,
        cancelRun,
    };
}
