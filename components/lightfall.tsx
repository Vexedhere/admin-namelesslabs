"use client";
import { useEffect, useRef } from "react";

type LightfallProps = { className?: string };
export default function Lightfall({ className = "" }: LightfallProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = canvasRef.current;
    const host = canvas?.parentElement;
    const ctx = canvas?.getContext("2d", { alpha: true });
    if (!canvas || !host || !ctx) return;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let width = 0, height = 0, raf = 0, last = 0;
    let pointer = { x: -1000, y: -1000 };
    const streaks = Array.from({ length: 46 }, (_, i) => ({
      x: Math.random(), y: Math.random(), length: 30 + Math.random() * 150,
      speed: .12 + Math.random() * .34, alpha: .08 + Math.random() * .28,
      width: .35 + Math.random() * 1.1, phase: Math.random() * 6.28,
      violet: i % 5 === 0
    }));
    const resize = () => {
      const rect = host.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = rect.width; height = rect.height;
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    const move = (e: PointerEvent) => {
      const r = host.getBoundingClientRect();
      pointer = { x: e.clientX - r.left, y: e.clientY - r.top };
    };
    const draw = (now: number) => {
      const dt = Math.min(.04, (now - (last || now)) / 1000); last = now;
      ctx.clearRect(0, 0, width, height);
      const glow = ctx.createRadialGradient(width * .52, height * .08, 0, width * .52, height * .08, height * .8);
      glow.addColorStop(0, "rgba(123,91,255,.13)"); glow.addColorStop(.42, "rgba(66,53,124,.045)"); glow.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = glow; ctx.fillRect(0, 0, width, height);
      for (const s of streaks) {
        if (!reduce) s.y += dt * s.speed;
        if (s.y > 1.15) { s.y = -.15; s.x = Math.random(); }
        const x = s.x * width + Math.sin(s.phase + now * .0002) * 12;
        const y = s.y * height;
        const near = Math.max(0, 1 - Math.hypot(x - pointer.x, y - pointer.y) / 210);
        const len = s.length * (.7 + near * .7);
        const grad = ctx.createLinearGradient(x, y - len, x, y);
        const tint = s.violet ? "166,126,255" : "220,224,255";
        grad.addColorStop(0, "rgba(" + tint + ",0)");
        grad.addColorStop(.75, "rgba(" + tint + "," + (s.alpha * (.55 + near)) + ")");
        grad.addColorStop(1, "rgba(255,255,255," + (s.alpha * (1 + near)) + ")");
        ctx.strokeStyle = grad; ctx.lineWidth = s.width + near * .5;
        ctx.shadowBlur = s.violet ? 13 : 8; ctx.shadowColor = s.violet ? "rgba(142,102,255,.8)" : "rgba(190,205,255,.45)";
        ctx.beginPath(); ctx.moveTo(x, y - len); ctx.lineTo(x, y); ctx.stroke();
      }
      ctx.shadowBlur = 0;
      if (!reduce) raf = requestAnimationFrame(draw);
    };
    const observer = new ResizeObserver(resize); observer.observe(host);
    window.addEventListener("pointermove", move, { passive: true });
    document.addEventListener("visibilitychange", () => { if (document.hidden) cancelAnimationFrame(raf); else if (!reduce) raf = requestAnimationFrame(draw); });
    resize(); draw(performance.now());
    return () => { cancelAnimationFrame(raf); observer.disconnect(); window.removeEventListener("pointermove", move); };
  }, []);
  return <canvas ref={canvasRef} aria-hidden="true" className={"lightfall " + className} />;
}
