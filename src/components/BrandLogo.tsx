import React from 'react';

export const BrandLogo: React.FC<{ className?: string }> = ({ className = 'w-11 h-11' }) => {
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="sct-shield-grad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#22c55e" />
          <stop offset="100%" stopColor="#059669" />
        </linearGradient>
        <linearGradient id="sct-inner-grad" x1="32" y1="10" x2="32" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#122119" />
          <stop offset="100%" stopColor="#070c09" />
        </linearGradient>
      </defs>
      {/* Outer shield */}
      <path
        d="M32 4L56 13.5V30.5C56 44.8 45.6 56.2 32 60C18.4 56.2 8 44.8 8 30.5V13.5L32 4Z"
        fill="url(#sct-inner-grad)"
        stroke="url(#sct-shield-grad)"
        strokeWidth="2.5"
      />
      {/* Inner cyber hex/hood silhouette */}
      <path
        d="M32 13C24.5 13 19 19.2 19 27.5L16.5 41.5C20.8 46.8 26 50.2 32 52C38 50.2 43.2 46.8 47.5 41.5L45 27.5C45 19.2 39.5 13 32 13Z"
        fill="#0d1912"
        stroke="#22c55e"
        strokeWidth="1.5"
        strokeOpacity="0.6"
      />
      {/* Hooded visor */}
      <path
        d="M32 16.5L23.5 28L27 37.5H37L40.5 28L32 16.5Z"
        fill="#050806"
        stroke="#22c55e"
        strokeWidth="1.4"
      />
      {/* Visor nodes */}
      <path d="M26.5 29.5L30.5 31.2" stroke="#4ade80" strokeWidth="2" strokeLinecap="round" />
      <path d="M37.5 29.5L33.5 31.2" stroke="#4ade80" strokeWidth="2" strokeLinecap="round" />
      {/* Base circuit accent */}
      <path d="M24 44.5H40" stroke="#22c55e" strokeWidth="1.5" strokeLinecap="round" strokeOpacity="0.7" />
      <circle cx="32" cy="44.5" r="2" fill="#4ade80" />
    </svg>
  );
};
