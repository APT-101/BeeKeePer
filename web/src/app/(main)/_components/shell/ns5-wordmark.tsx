import * as React from "react";

// NS-5 几何字标（SVG 手绘）：等技术方块笔画，圆角端点，随 currentColor 变色。
export function Ns5Wordmark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 64 20"
      className={className}
      fill="none"
      stroke="currentColor"
      strokeWidth={3.2}
      strokeLinecap="round"
      strokeLinejoin="round"
      role="img"
      aria-label="NS-5"
    >
      <path d="M1.6 18.4V1.6L15.2 18.4V1.6" />
      <path d="M32 2.8H18.4V10H32V17.2H18.4" />
      <path d="M34.8 10.2H43" />
      <path d="M58.8 2.8H45.2V10H55.4V17.2H45.2" />
    </svg>
  );
}
