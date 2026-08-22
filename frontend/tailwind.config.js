/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        // ---- Bl4ckHawk design tokens ----
        // Deep navy-black (not pure black) — the "ops room at night" base.
        void: "#0B0F14",
        panel: "#131A22",
        panelraised: "#1A2330",
        hairline: "#232D38",
        // Signal amber — the radar/scanning accent, used sparingly.
        signal: "#FFB020",
        signalmuted: "#8A5E1E",
        // Severity scale
        risklow: "#3DDC97",
        riskmed: "#FFD166",
        riskhigh: "#FF8C42",
        riskcrit: "#FF4D4D",
        // Text
        ink: "#E8EDF2",
        inkmuted: "#7C8896",
      },
      fontFamily: {
        display: ["Saira", "sans-serif"],
        body: ["Saira", "sans-serif"],
        mono: ["Saira", "sans-serif"],
      },
      boxShadow: {
        panel: "0 0 0 1px #232D38, 0 8px 24px rgba(0,0,0,0.35)",
      },
    },
  },
  plugins: [],
};
