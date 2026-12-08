/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        wa: {
          green: 'rgb(var(--wa-green-rgb) / <alpha-value>)',
          darkGreen: 'rgb(var(--wa-dark-green-rgb) / <alpha-value>)',
          background: 'rgb(var(--wa-background-rgb) / <alpha-value>)',
          sidebar: 'rgb(var(--wa-sidebar-rgb) / <alpha-value>)',
          header: 'rgb(var(--wa-header-rgb) / <alpha-value>)',
          sent: 'rgb(var(--wa-message-sent-rgb) / <alpha-value>)',
          received: 'rgb(var(--wa-message-received-rgb) / <alpha-value>)',
          border: 'rgb(var(--wa-border-rgb) / <alpha-value>)',
          textPrimary: 'rgb(var(--wa-primary-text-rgb) / <alpha-value>)',
          textSecondary: 'rgb(var(--wa-secondary-text-rgb) / <alpha-value>)',
          panel: 'rgb(var(--wa-panel-bg-rgb) / <alpha-value>)',
          hover: 'rgb(var(--wa-hover-rgb) / <alpha-value>)',
        },
      },
      fontFamily: {
        sans: ['"Segoe UI"', 'Helvetica Neue', 'Helvetica', 'Arial', 'sans-serif'],
        mono: ['Consolas', '"Cascadia Mono"', '"Courier New"', 'monospace'],
      },
      screens: {
        sm: '768px',
        md: '1024px',
        lg: '1280px',
        xl: '1440px',
        '2xl': '1600px',
        '3xl': '1920px',
      },
    },
  },
  plugins: [],
};
