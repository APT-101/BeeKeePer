import * as React from "react";

type Props = React.SVGProps<SVGSVGElement>;

// Horizon3 风格探索图节点图标：单色线稿、24×24、1.8 描边、无底色。
function Stroke({ children, ...rest }: Props) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...rest}
    >
      {children}
    </svg>
  );
}

export function FlagGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <path d="M6 21V4" />
      <path d="M6 5h12l-2.5 4L18 13H6" />
    </Stroke>
  );
}

export function BurstGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <path
        fill="currentColor"
        stroke="none"
        d="M12 2l1.6 5.2L17 4.2l-1.6 5 5.4-.6-4.3 3.4 4.3 3.4-5.4-.6 1.6 5-3.4-3-1.6 5.2-1.6-5.2-3.4 3 1.6-5-5.4.6 4.3-3.4L3 8.6l5.4.6-1.6-5 3.4 3L12 2z"
      />
    </Stroke>
  );
}

export function TargetGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <circle cx="12" cy="12" r="8" />
      <circle cx="12" cy="12" r="3.4" />
      <path d="M12 2v3M12 19v3M2 12h3M19 12h3" />
    </Stroke>
  );
}

export function CompassGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M15.5 8.5l-2.1 4.9-4.9 2.1 2.1-4.9z" />
    </Stroke>
  );
}

export function ServerGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <rect x="4" y="4" width="16" height="6" rx="1.5" />
      <rect x="4" y="14" width="16" height="6" rx="1.5" />
      <path d="M8 7h.01M8 17h.01" />
    </Stroke>
  );
}

export function ShieldBoltGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <path d="M12 3l7 2.6v5.9c0 4.3-2.8 7.6-7 9.5-4.2-1.9-7-5.2-7-9.5V5.6L12 3z" />
      <path fill="currentColor" stroke="none" d="M13.2 7.8L9.6 13h2.6l-1 3.4 3.6-5.2h-2.6z" />
    </Stroke>
  );
}

export function BulbGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <path d="M9 18h6M10 21h4" />
      <path d="M12 3a6 6 0 00-3.6 10.8c.6.5 1 1.2 1.1 2h5c.1-.8.5-1.5 1.1-2A6 6 0 0012 3z" />
    </Stroke>
  );
}

export function LayersGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <rect x="5" y="11" width="14" height="9" rx="2" />
      <path d="M8 11V8a4 4 0 018 0v3" />
    </Stroke>
  );
}


export function KeyGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <circle cx="8" cy="15" r="3.5" />
      <path d="M10.5 12.5L20 3M16.5 6.5l2.5 2.5M13.5 9.5l2 2" />
    </Stroke>
  );
}

export function LockGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <rect x="5" y="11" width="14" height="9" rx="2" />
      <path d="M8 11V8a4 4 0 018 0v3" />
      <path d="M12 15v2" />
    </Stroke>
  );
}

export function CookieGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <path d="M20.5 12.5A8.5 8.5 0 1111.5 3.5a3.2 3.2 0 004.5 4.5 3.2 3.2 0 004.5 4.5z" />
      <circle cx="8.5" cy="13" r=".6" fill="currentColor" />
      <circle cx="12" cy="16.5" r=".6" fill="currentColor" />
      <circle cx="15" cy="12" r=".6" fill="currentColor" />
    </Stroke>
  );
}

export function TokenGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <path d="M4 8a2 2 0 002-2h12a2 2 0 002 2v2a2 2 0 000 4v2a2 2 0 00-2 2H6a2 2 0 00-2-2v-2a2 2 0 000-4z" />
      <path d="M14 7v2M14 11v2M14 15v2" />
    </Stroke>
  );
}

export function HashGlyph(props: Props) {
  return (
    <Stroke {...props}>
      <path d="M5 9h14M5 15h14M10 4L8 20M16 4l-2 16" />
    </Stroke>
  );
}
