import { defineConfig } from "tsup";

export default defineConfig([
  {
    entry: ["src/index.ts"],
    format: ["esm", "cjs"],
    dts: true,
    sourcemap: true,
    clean: true,
    outDir: "dist",
    splitting: false,
    target: "node22",
  },
  {
    entry: ["src/cli/index.ts"],
    format: ["esm"],
    dts: false,
    sourcemap: false,
    outDir: "dist/cli",
    banner: { js: "#!/usr/bin/env node" },
    splitting: false,
    target: "node22",
  },
]);
