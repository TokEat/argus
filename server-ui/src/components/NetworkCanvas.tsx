import React, { useRef, useEffect, useCallback, useMemo } from 'react';

interface Props {
    count?: number;
    linkDist?: number;
    color?: string;
    speed?: number;
    showRadial?: boolean;
    style?: React.CSSProperties;
}

interface Dot {
    x: number;
    y: number;
    vx: number;
    vy: number;
    r: number;
    pulse: number;
}

function hexToRgb(hex: string): { r: number; g: number; b: number } {
    const clean = hex.replace('#', '');
    return {
        r: parseInt(clean.substring(0, 2), 16) || 14,
        g: parseInt(clean.substring(2, 4), 16) || 165,
        b: parseInt(clean.substring(4, 6), 16) || 233,
    };
}

const NetworkCanvas: React.FC<Props> = ({
    count = 60,
    linkDist = 150,
    color = '#0ea5e9',
    speed = 0.3,
    showRadial = false,
    style,
}) => {
    const canvasRef = useRef<HTMLCanvasElement>(null);
    const containerRef = useRef<HTMLDivElement>(null);
    const dots = useRef<Dot[]>([]);
    const dpr = useRef(1);
    const time = useRef(0);

    const rgb = useMemo(() => hexToRgb(color), [color]);

    const initDots = useCallback((w: number, h: number) => {
        dots.current = Array.from({ length: count }, () => ({
            x: Math.random() * w,
            y: Math.random() * h,
            vx: (Math.random() - 0.5) * speed,
            vy: (Math.random() - 0.5) * speed,
            r: 1.2 + Math.random() * 1.8,
            pulse: Math.random() * Math.PI * 2,
        }));
    }, [count, speed]);

    const resize = useCallback(() => {
        const canvas = canvasRef.current;
        const container = containerRef.current;
        if (!canvas || !container) return;
        const rect = container.getBoundingClientRect();
        dpr.current = window.devicePixelRatio || 1;
        canvas.width = rect.width * dpr.current;
        canvas.height = rect.height * dpr.current;
        canvas.style.width = `${rect.width}px`;
        canvas.style.height = `${rect.height}px`;
        if (dots.current.length === 0) {
            initDots(rect.width, rect.height);
        }
    }, [initDots]);

    useEffect(() => {
        resize();
        window.addEventListener('resize', resize);
        return () => window.removeEventListener('resize', resize);
    }, [resize]);

    useEffect(() => {
        const canvas = canvasRef.current;
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;

        const reducedMotionQuery = typeof window.matchMedia === 'function'
            ? window.matchMedia('(prefers-reduced-motion: reduce)')
            : null;

        const drawFrame = (advanceMotion: boolean) => {
            const w = canvas.width / dpr.current;
            const h = canvas.height / dpr.current;
            if (w <= 0 || h <= 0) return;

            ctx.save();
            ctx.scale(dpr.current, dpr.current);
            ctx.clearRect(0, 0, w, h);

            if (advanceMotion) {
                time.current += 0.016;
            }
            const t = time.current;

            dots.current.forEach((d) => {
                if (advanceMotion) {
                    d.x += d.vx;
                    d.y += d.vy;
                    if (d.x < 0 || d.x > w) d.vx *= -1;
                    if (d.y < 0 || d.y > h) d.vy *= -1;
                    d.pulse += 0.02;
                }

                const alpha = 0.3 + Math.sin(d.pulse) * 0.2;
                ctx.fillStyle = `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${alpha})`;
                ctx.beginPath();
                ctx.arc(d.x, d.y, d.r, 0, Math.PI * 2);
                ctx.fill();
            });

            for (let i = 0; i < dots.current.length; i++) {
                for (let j = i + 1; j < dots.current.length; j++) {
                    const a = dots.current[i];
                    const b = dots.current[j];
                    const dx = a.x - b.x;
                    const dy = a.y - b.y;
                    const dist = Math.sqrt(dx * dx + dy * dy);
                    if (dist > linkDist) continue;
                    const alpha = (1 - dist / linkDist) * 0.15;
                    ctx.strokeStyle = `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${alpha})`;
                    ctx.lineWidth = 0.5;
                    ctx.beginPath();
                    ctx.moveTo(a.x, a.y);
                    ctx.lineTo(b.x, b.y);
                    ctx.stroke();
                }
            }

            if (showRadial) {
                const cx = w / 2;
                const cy = h / 2;
                const pulseR = 120 + Math.sin(t * 0.8) * 30;
                const grad = ctx.createRadialGradient(cx, cy, 0, cx, cy, pulseR);
                grad.addColorStop(0, `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0.08)`);
                grad.addColorStop(1, `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, 0)`);
                ctx.fillStyle = grad;
                ctx.beginPath();
                ctx.arc(cx, cy, pulseR, 0, Math.PI * 2);
                ctx.fill();
            }

            ctx.restore();
        };

        let animationFrame = 0;
        let running = false;

        const stopLoop = () => {
            if (!running) return;
            running = false;
            window.cancelAnimationFrame(animationFrame);
        };

        const ticker = () => {
            if (!running) return;
            drawFrame(true);
            animationFrame = window.requestAnimationFrame(ticker);
        };

        const syncPlayback = () => {
            if (reducedMotionQuery?.matches) {
                stopLoop();
                drawFrame(false);
                return;
            }
            if (document.hidden) {
                stopLoop();
                return;
            }
            if (!running) {
                running = true;
                animationFrame = window.requestAnimationFrame(ticker);
            }
        };

        syncPlayback();
        document.addEventListener('visibilitychange', syncPlayback);
        reducedMotionQuery?.addEventListener?.('change', syncPlayback);

        return () => {
            stopLoop();
            document.removeEventListener('visibilitychange', syncPlayback);
            reducedMotionQuery?.removeEventListener?.('change', syncPlayback);
        };
    }, [count, linkDist, speed, showRadial, rgb.r, rgb.g, rgb.b]);

    return (
        <div
            ref={containerRef}
            style={{
                position: 'absolute',
                inset: 0,
                overflow: 'hidden',
                pointerEvents: 'none',
                ...style,
            }}
        >
            <canvas
                ref={canvasRef}
                style={{ display: 'block', width: '100%', height: '100%' }}
            />
        </div>
    );
};

export default NetworkCanvas;
