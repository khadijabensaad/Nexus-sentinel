/** @type {import('tailwindcss').Config} */
const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;

export default {
  darkMode: ["class"],
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: v("bg"),
        surface: v("surface"),
        raised: v("raised"),
        line: v("line"),
        ink: v("ink"),
        muted: v("muted"),
        primary: v("primary"),
        accent: v("accent"),
        secondary: v("secondary"),
        danger: v("danger"),
        success: v("success"),
        warning: v("warning"),
      },
      fontFamily: {
        sans: ["Sora", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
      },
      fontSize: {
        "2xs": ["11px", "15px"],
        xs: ["12px", "17px"],
        sm: ["13px", "19px"],
        base: ["14px", "21px"],
        lg: ["16px", "23px"],
        xl: ["20px", "27px"],
        "2xl": ["26px", "32px"],
        "3xl": ["34px", "38px"],
      },
      borderRadius: { xl: "14px", "2xl": "18px" },
      boxShadow: {
        glass: "0 1px 0 rgb(var(--hl) / 0.06) inset, 0 12px 32px -18px rgb(var(--shadow) / 0.55)",
        glow: "0 0 0 1px rgb(var(--primary) / 0.35), 0 8px 28px -10px rgb(var(--primary) / 0.55)",
      },
    },
  },
  plugins: [],
};
