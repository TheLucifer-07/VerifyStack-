import react from "eslint-plugin-react";
import globals from "globals";
export default [
  {
    files: ["src/**/*.{js,jsx}"],
    plugins: { react },
    languageOptions: {
      globals: globals.browser,
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    rules: {
      "react/jsx-uses-vars": "error",
      "react/jsx-no-undef": "error",
      "no-unused-vars": "error",
      "no-undef": "error",
      "no-unreachable": "error",
      "react/jsx-key": "error",
    },
  },
];
