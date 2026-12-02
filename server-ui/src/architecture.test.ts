import { describe, expect, it } from 'vitest';

const RAW_MODULES = import.meta.glob('./**/*.{ts,tsx}', {
    query: '?raw',
    import: 'default',
    eager: true,
}) as Record<string, string>;

function normalizePosix(segments: string[]): string {
    const stack: string[] = [];
    for (const part of segments) {
        if (!part || part === '.') continue;
        if (part === '..') {
            stack.pop();
        } else {
            stack.push(part);
        }
    }
    return stack.join('/');
}

function resolveRelativeSpecifier(fromRelFile: string, specifier: string): string {
    const dirParts = fromRelFile.split('/').slice(0, -1);
    const specParts = specifier.split('/');
    return normalizePosix([...dirParts, ...specParts]);
}

function extractRelativeImportTargets(relFile: string, content: string): string[] {
    const targets: string[] = [];
    const importRegex = /\b(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]|\bimport\(\s*['"](\.[^'"]+)['"]\s*\)/g;
    let match: RegExpExecArray | null;
    while ((match = importRegex.exec(content)) !== null) {
        const raw = match[1] || match[2];
        if (!raw) continue;
        targets.push(resolveRelativeSpecifier(relFile, raw));
    }
    return targets;
}

const PRODUCTION_FILES: Array<[string, string]> = Object.entries(RAW_MODULES)
    .map(([key, content]): [string, string] => [key.replace(/^\.\//, ''), content])
    .filter(([relFile]) => {
        if (relFile.startsWith('smoke/') || relFile.startsWith('test/')) return false;
        if (relFile.endsWith('.d.ts') || /\.test\.(ts|tsx)$/.test(relFile)) return false;
        return true;
    });

describe('frontend architecture boundaries and Single Source of Truth', () => {
    it('enforces unidirectional dependencies across constants, utils, services, components/contexts/features, and pages/layouts', () => {
        const forbiddenByLayer: Record<string, string[]> = {
            constants: ['utils/', 'services/', 'contexts/', 'components/', 'features/', 'layouts/', 'pages/'],
            utils: ['services/', 'contexts/', 'components/', 'features/', 'layouts/', 'pages/'],
            services: ['contexts/', 'components/', 'features/', 'layouts/', 'pages/'],
            contexts: ['layouts/', 'pages/'],
            components: ['layouts/', 'pages/'],
            features: ['layouts/', 'pages/'],
        };

        const violations: string[] = [];
        for (const [relFile, content] of PRODUCTION_FILES) {
            const topDir = relFile.split('/')[0];
            const forbiddenPrefixes = forbiddenByLayer[topDir];
            if (!forbiddenPrefixes) continue;

            for (const target of extractRelativeImportTargets(relFile, content)) {
                if (forbiddenPrefixes.some((prefix) => target === prefix.slice(0, -1) || target.startsWith(prefix))) {
                    violations.push(`${relFile} -> ${target}`);
                }
            }
        }

        expect(violations).toEqual([]);
    });

    it('keeps session and active-project localStorage ownership strictly inside utils/session.ts', () => {
        const sessionKeyStorageRegex = /localStorage\.(?:getItem|setItem|removeItem)\(\s*['"](?:token|tenant_id|user_id|username|active_project_id)['"]/;
        const violations = PRODUCTION_FILES
            .filter(([relFile, content]) => relFile !== 'utils/session.ts' && sessionKeyStorageRegex.test(content))
            .map(([relFile]) => relFile);

        expect(violations).toEqual([]);
    });

    it('keeps normalizeSeverity defined solely in constants/severity.ts', () => {
        const duplicateDefRegex = /\b(?:function\s+normalizeSeverity|const\s+normalizeSeverity\s*=)/;
        const violations = PRODUCTION_FILES
            .filter(([relFile, content]) => relFile !== 'constants/severity.ts' && duplicateDefRegex.test(content))
            .map(([relFile]) => relFile);

        expect(violations).toEqual([]);
    });
});
