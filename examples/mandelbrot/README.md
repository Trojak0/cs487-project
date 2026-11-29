# mandelbrot-term

A small, real Node project for trying `taster check`: it draws the Mandelbrot set in your terminal in true color, or writes it to an image.

```bash
taster check          # from this folder: check every dependency BEFORE installing
npm ci                # only if it says PASS
npm start             # the whole set, sized to your terminal
npm run seahorse      # deep zoom into Seahorse Valley
npm start -- --center=-0.1011,0.9563 --zoom=60 --palette=neon
npm run png           # writes mandelbrot.png (1600x1000) with a progress bar
npm start -- --out=fractal.webp   # .webp/.jpg/.avif go through sharp
npm start -- --help
```

## Why these dependencies

They are useful here, and together they look like a normal project's dependency tree, which is what TASTER is supposed to handle:

| Package | Used for | Why it is interesting for TASTER |
|---|---|---|
| `commander` | command-line options | popular, no install scripts |
| `chalk` | true-color output | a common typosquatting target |
| `complex.js` | complex numbers (view mapping, cardioid/bulb shortcut) | a real math library |
| `cli-progress` | progress bar for image renders | pulls in its own dependencies |
| `pngjs` | PNG output | pure JavaScript |
| `sharp` | WebP/JPEG/AVIF output | native code, shipped as per-platform optional packages (TASTER fetches only the one for your machine) |
| `esbuild` (dev) | `npm run build` bundles the CLI into `dist/` | **has a real `postinstall` script**, so TASTER traces a harmless install script and must call it SAFE |

## How the math works (`src/fractal.js`)

For each pixel, take the point `c` it stands for and repeat `z = z² + c` starting at `z = 0`. If `|z|` grows past 2 it will run off to infinity; the number of steps that took picks the color. If it never escapes within `--iter` steps, the point is in the set and drawn black. Two shortcuts skip the work for the biggest black regions (the main cardioid and the period-2 bulb), and a "smooth" iteration count removes the color banding. In the terminal, each character is two pixels: `▀` with the top pixel as text color and the bottom one as background.
