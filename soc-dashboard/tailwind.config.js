/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        surface: {
          DEFAULT: "#020617",
          secondary: "#09090b",
          card: "#0f172a",
          hover: "#1e293b",
        },
        destructive: {
          DEFAULT: "#dc2626",
          hover: "#b91c1c",
          muted: "#7f1d1d",
          glow: "rgba(220, 38, 38, 0.3)",
        },
        suspicious: {
          DEFAULT: "#f59e0b",
          hover: "#d97706",
          muted: "#78350f",
          glow: "rgba(245, 158, 11, 0.3)",
        },
        normal: {
          DEFAULT: "#10b981",
          hover: "#059669",
          muted: "#064e3b",
          glow: "rgba(16, 185, 129, 0.3)",
        },
      },
      fontFamily: {
        mono: ["JetBrains Mono", "Fira Code", "monospace"],
        sans: ["Inter", "system-ui", "sans-serif"],
      },
    },
  },
  plugins: [],
};
