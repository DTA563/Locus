/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: '#090B0F',
        'surface-solid': '#12161F',
        'text-primary': '#F3F5F8',
        'text-secondary': '#9BA4B5',
        verified: '#10B981',
        caution: '#F59E0B',
        failed: '#EF4444',
      },
      fontFamily: {
        sans: ['Inter', 'Segoe UI Variable', 'SF Pro Display', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'SF Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
    },
  },
  plugins: [],
};
