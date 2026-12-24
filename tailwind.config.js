/** @type {import('tailwindcss').Config} */
// The slate scale and `ink` are CSS variables (public/css/app.css) so the same
// classes serve the dark and the light theme.
const shade = (name) => `rgb(var(--${name}) / <alpha-value>)`;

module.exports = {
  content: ['./public/index.html'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        ping: { orange: '#f26522', dark: '#1a1a2e' },
        ink: shade('ink'),
        slate: Object.fromEntries(
          [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950].map(step => [step, shade(`s-${step}`)])
        )
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', 'system-ui', '-apple-system', '"Segoe UI"', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace']
      }
    }
  },
  plugins: []
};
