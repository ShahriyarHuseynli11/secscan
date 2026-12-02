/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: { 950: "#07090b", 900: "#0a0c0f", 850: "#0e1116", 800: "#12161c", 700: "#1a1f27", 600: "#232934", 500: "#333b49" },
        paper: "#e9ecf1",
        mute: "#8a93a2",
        faint: "#5d6675",
        acid: { DEFAULT: "#c8ff4d", dim: "#a3d63a" },
        sev: { critical: "#ff4d6d", high: "#ff9248", medium: "#f5c542", low: "#4da3ff" },
      },
      fontFamily: {
        sans: ['"Space Grotesk Variable"', "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono Variable"', "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
      keyframes: {
        rise: { "0%": { opacity: "0", transform: "translateY(10px)" }, "100%": { opacity: "1", transform: "translateY(0)" } },
        sweep: { "0%": { transform: "translateX(-100%)" }, "100%": { transform: "translateX(400%)" } },
        blink: { "0%,100%": { opacity: "1" }, "50%": { opacity: "0.25" } },
      },
      animation: {
        rise: "rise .5s cubic-bezier(.2,.7,.2,1) both",
        sweep: "sweep 1.6s linear infinite",
        blink: "blink 1.2s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};
