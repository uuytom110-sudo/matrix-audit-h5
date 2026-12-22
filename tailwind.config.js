export default {
  content: ['./index.html', './src/**/*.{vue,js}'],
  theme: { extend: { colors: {
    brand: 'rgb(var(--brand-rgb) / <alpha-value>)',
    accent: 'rgb(var(--accent-rgb) / <alpha-value>)'
  } } }
}
