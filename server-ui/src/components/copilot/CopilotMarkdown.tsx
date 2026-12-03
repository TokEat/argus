import React from 'react';
import type { AIEditableTarget } from '../../contexts/GlobalAIContext';

export interface ProposedContentEdit {
    type: 'poc' | 'exp';
    content: string;
}

export type ProposedEdit = ProposedContentEdit;

export interface ToolTrace {
    id: string;
    name: string;
    args?: string;
    result?: string;
    status: 'running' | 'done' | 'error';
    durationMs?: number;
}

export interface ChatMessage {
    role: 'user' | 'assistant' | 'system' | 'tool';
    content: string;
    toolTrace?: ToolTrace;
    proposedEdit?: ProposedEdit;
    pendingActions?: API.CopilotPendingAction[];
}

const safeHref = (href: string) => {
    const trimmed = href.trim();
    if (/^(https?:|mailto:)/i.test(trimmed)) return trimmed;
    return '#';
};

const renderInlineMarkdown = (text: string): React.ReactNode[] => {
    const nodes: React.ReactNode[] = [];
    const pattern = /(\*\*(.+?)\*\*|\*(.+?)\*|~~(.+?)~~|`([^`]+)`|\[([^\]]+)\]\(([^)]+)\))/g;
    let lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = pattern.exec(text)) !== null) {
        if (match.index > lastIndex) {
            nodes.push(text.slice(lastIndex, match.index));
        }
        if (match[2]) {
            nodes.push(<strong key={`b-${match.index}`}>{match[2]}</strong>);
        } else if (match[3]) {
            nodes.push(<em key={`i-${match.index}`}>{match[3]}</em>);
        } else if (match[4]) {
            nodes.push(<del key={`s-${match.index}`}>{match[4]}</del>);
        } else if (match[5]) {
            nodes.push(<code key={`c-${match.index}`}>{match[5]}</code>);
        } else if (match[6] && match[7]) {
            nodes.push(
                <a key={`a-${match.index}`} href={safeHref(match[7])} target="_blank" rel="noreferrer">
                    {match[6]}
                </a>,
            );
        }
        lastIndex = pattern.lastIndex;
    }

    if (lastIndex < text.length) {
        nodes.push(text.slice(lastIndex));
    }
    return nodes;
};

const isTableSeparator = (line: string) => /^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(line.trim());

const parseTableCells = (line: string): string[] => {
    let trimmed = line.trim();
    if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
    if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
    return trimmed.split('|').map((cell) => cell.trim());
};

const parseTableAlign = (line: string): ('left' | 'center' | 'right' | undefined)[] => (
    parseTableCells(line).map((cell) => {
        const trimmed = cell.trim().replace(/\s/g, '');
        if (trimmed.startsWith(':') && trimmed.endsWith(':')) return 'center';
        if (trimmed.endsWith(':')) return 'right';
        if (trimmed.startsWith(':')) return 'left';
        return undefined;
    })
);

export const MarkdownMessage: React.FC<{ content: string }> = ({ content }) => {
    const blocks: React.ReactNode[] = [];
    const lines = content.replace(/\r\n/g, '\n').split('\n');
    let paragraph: string[] = [];
    let listItems: string[] = [];
    let listType: 'ul' | 'ol' | null = null;
    let codeLines: string[] = [];
    let codeLang = '';
    let inCode = false;
    let quoteLines: string[] = [];

    const flushParagraph = () => {
        if (paragraph.length === 0) return;
        blocks.push(<p key={`p-${blocks.length}`}>{renderInlineMarkdown(paragraph.join(' '))}</p>);
        paragraph = [];
    };

    const flushList = () => {
        if (!listType || listItems.length === 0) return;
        const Tag = listType;
        blocks.push(
            <Tag key={`l-${blocks.length}`}>
                {listItems.map((item, index) => (
                    <li key={index}>{renderInlineMarkdown(item)}</li>
                ))}
            </Tag>,
        );
        listItems = [];
        listType = null;
    };

    const flushCode = () => {
        blocks.push(
            <pre key={`code-${blocks.length}`} data-lang={codeLang || undefined}>
                <code>{codeLines.join('\n')}</code>
            </pre>,
        );
        codeLines = [];
        codeLang = '';
    };

    const flushQuote = () => {
        if (quoteLines.length === 0) return;
        blocks.push(
            <blockquote key={`q-${blocks.length}`}>
                {quoteLines.map((ql, qi) => (
                    <span key={qi}>{renderInlineMarkdown(ql)}{qi < quoteLines.length - 1 ? <br /> : null}</span>
                ))}
            </blockquote>,
        );
        quoteLines = [];
    };

    const flushAll = () => {
        flushParagraph();
        flushList();
        flushQuote();
    };

    const tryConsumeTable = (startIdx: number): number => {
        if (startIdx + 1 >= lines.length) return -1;
        const headerLine = lines[startIdx].trim();
        const sepLine = lines[startIdx + 1].trim();
        if (!headerLine.includes('|') || !isTableSeparator(sepLine)) return -1;

        const headers = parseTableCells(headerLine);
        const aligns = parseTableAlign(sepLine);
        const bodyRows: string[][] = [];
        let idx = startIdx + 2;
        while (idx < lines.length) {
            const row = lines[idx].trim();
            if (!row || !row.includes('|')) break;
            bodyRows.push(parseTableCells(row));
            idx++;
        }

        blocks.push(
            <div key={`tw-${blocks.length}`} className="ai-md-table-wrap">
                <table key={`t-${blocks.length}`}>
                    <thead>
                        <tr>
                            {headers.map((h, hi) => (
                                <th key={hi} style={aligns[hi] ? { textAlign: aligns[hi] } : undefined}>
                                    {renderInlineMarkdown(h)}
                                </th>
                            ))}
                        </tr>
                    </thead>
                    <tbody>
                        {bodyRows.map((row, ri) => (
                            <tr key={ri}>
                                {headers.map((_, ci) => (
                                    <td key={ci} style={aligns[ci] ? { textAlign: aligns[ci] } : undefined}>
                                        {renderInlineMarkdown(row[ci] || '')}
                                    </td>
                                ))}
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>,
        );

        return idx;
    };

    let i = 0;
    while (i < lines.length) {
        const line = lines[i];
        const trimmed = line.trim();

        if (trimmed.startsWith('```')) {
            flushAll();
            if (inCode) {
                flushCode();
                inCode = false;
            } else {
                inCode = true;
                codeLang = trimmed.slice(3).trim();
                codeLines = [];
            }
            i++;
            continue;
        }
        if (inCode) {
            codeLines.push(line);
            i++;
            continue;
        }
        if (!trimmed) {
            flushAll();
            i++;
            continue;
        }
        if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
            flushAll();
            blocks.push(<hr key={`hr-${blocks.length}`} />);
            i++;
            continue;
        }
        if (trimmed.includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1]?.trim())) {
            flushAll();
            const nextIdx = tryConsumeTable(i);
            if (nextIdx > 0) {
                i = nextIdx;
                continue;
            }
        }
        const heading = /^(#{1,6})\s+(.+)$/.exec(trimmed);
        if (heading) {
            flushAll();
            const level = Math.min(heading[1].length, 6);
            blocks.push(React.createElement(`h${level}`, { key: `h-${blocks.length}` }, renderInlineMarkdown(heading[2])));
            i++;
            continue;
        }
        const quoteMatch = /^>\s?(.*)$/.exec(trimmed);
        if (quoteMatch) {
            flushParagraph();
            flushList();
            quoteLines.push(quoteMatch[1]);
            i++;
            continue;
        }
        if (quoteLines.length > 0) {
            flushQuote();
        }
        const unordered = /^[-*+]\s+(.+)$/.exec(trimmed);
        if (unordered) {
            flushParagraph();
            flushQuote();
            if (listType && listType !== 'ul') flushList();
            listType = 'ul';
            listItems.push(unordered[1]);
            i++;
            continue;
        }
        const ordered = /^\d+[.)]\s+(.+)$/.exec(trimmed);
        if (ordered) {
            flushParagraph();
            flushQuote();
            if (listType && listType !== 'ol') flushList();
            listType = 'ol';
            listItems.push(ordered[1]);
            i++;
            continue;
        }
        flushList();
        flushQuote();
        paragraph.push(trimmed);
        i++;
    }

    if (inCode) flushCode();
    flushAll();

    return <div className="ai-markdown">{blocks}</div>;
};

export const findLastToolMessageIndex = (messages: ChatMessage[]) => {
    for (let index = messages.length - 1; index >= 0; index -= 1) {
        if (messages[index].role === 'tool') return index;
    }
    return -1;
};

export const extractPocEdit = (content: string, editableTarget?: AIEditableTarget): ProposedEdit | undefined => {
    if (editableTarget?.type !== 'poc') return undefined;
    const fence = /```(?:ya?ml|yaml)\s*\n([\s\S]*?)```/i.exec(content);
    const candidate = (fence?.[1] || '').trim();
    if (!candidate) return undefined;
    if (!/^id:\s*.+/m.test(candidate) || !/\ninfo:\s*/m.test(candidate)) return undefined;
    return { type: 'poc', content: candidate.endsWith('\n') ? candidate : `${candidate}\n` };
};

export const extractExpEdit = (content: string, editableTarget?: AIEditableTarget): ProposedEdit | undefined => {
    if (editableTarget?.type !== 'exp') return undefined;
    const fence = /```(?:yak|yaklang)\s*\n([\s\S]*?)```/i.exec(content);
    const candidate = (fence?.[1] || '').trim();
    if (!candidate) return undefined;
    if (!/\bcli\./.test(candidate) || !/\byaksha\.result\s*\(/.test(candidate)) {
        return undefined;
    }
    return { type: 'exp', content: candidate.endsWith('\n') ? candidate : `${candidate}\n` };
};

export const stripPendingActionBlocks = (content: string) =>
    content.replace(/```pending_action\s*\n[\s\S]*?"action_type"[\s\S]*?```/gi, '').trim();
