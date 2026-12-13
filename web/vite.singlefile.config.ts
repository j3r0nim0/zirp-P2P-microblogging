import fs from 'node:fs';
import path from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

/**
 * Post-processes dist-single/index.html so the standalone tweeter.html file
 * has the crypto Web Worker inlined as a Blob URL (allowed by worker-src blob:)
 * and permits its own inlined module script without weakening the hosted CSP.
 */
function inlineSingleFileWorkerAndCsp(): Plugin {
  return {
    name: 'inline-singlefile-worker-and-csp',
    closeBundle() {
      const outDir = path.resolve(__dirname, 'dist-single');
      const htmlPath = path.join(outDir, 'index.html');
      if (!fs.existsSync(htmlPath)) return;

      let html = fs.readFileSync(htmlPath, 'utf8');
      const workerFile = fs.readdirSync(outDir).find((f) => /^crypto\.worker-.*\.js$/.test(f));
      if (workerFile) {
        const workerCode = fs.readFileSync(path.join(outDir, workerFile), 'utf8');
        const workerBlobExpr = `URL.createObjectURL(new Blob([${JSON.stringify(workerCode)}],{type:"application/javascript"}))`;
        html = html.replace(
          /new Worker\(new URL\(""\+new URL\("crypto\.worker-[^"]+\.js",import\.meta\.url\)\.href,import\.meta\.url\)/g,
          () => `new Worker(${workerBlobExpr}`
        );
      }

      html = html.replace("script-src 'self';", "script-src 'self' 'unsafe-inline';");
      fs.writeFileSync(htmlPath, html, 'utf8');
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), viteSingleFile(), inlineSingleFileWorkerAndCsp()],
  worker: {
    format: 'es',
  },
  build: {
    outDir: 'dist-single',
    emptyOutDir: true,
    assetsInlineLimit: 10_000_000,
  },
});
