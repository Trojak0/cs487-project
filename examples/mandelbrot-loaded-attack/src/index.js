#!/usr/bin/env node
// mandelbrot: draw the Mandelbrot set in the terminal, or save it as an image.
//
//   npm start                                   whole set, fits your terminal
//   npm run seahorse                            deep zoom into Seahorse Valley
//   npm start -- --center=-0.75,0.1 --zoom=20   any view
//   npm start -- --out=fractal.png --size=1600x1000
//   npm start -- --out=fractal.webp             (.webp, .jpg and .avif go through sharp)
import { writeFileSync } from 'node:fs';
import { extname } from 'node:path';
import chalk from 'chalk';
import cliProgress from 'cli-progress';
import { Command, InvalidArgumentError } from 'commander';
import Complex from 'complex.js';
import { PNG } from 'pngjs';
import { render } from './fractal.js';
import { PALETTE_NAMES, colorAt } from './palette.js';

const number = (name) => (v) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) throw new InvalidArgumentError(`${name} must be a positive number`);
  return n;
};
const parseCenter = (v) => {
  const [re, im] = v.split(',').map(Number);
  if (!Number.isFinite(re) || !Number.isFinite(im)) throw new InvalidArgumentError('use re,im, for example -0.75,0.1');
  return new Complex(re, im);
};
const parseSize = (v) => {
  const m = /^(\d+)x(\d+)$/.exec(v);
  if (!m) throw new InvalidArgumentError('use WIDTHxHEIGHT, for example 1600x1000');
  return { width: Number(m[1]), height: Number(m[2]) };
};

const program = new Command()
  .name('mandelbrot')
  .description('Render the Mandelbrot set in your terminal or to an image file.')
  .option('-c, --center <re,im>', 'point at the center of the view', parseCenter, new Complex(-0.65, 0))
  .option('-z, --zoom <n>', 'magnification (1 shows the whole set)', number('zoom'), 1)
  .option('-i, --iter <n>', 'maximum iterations (raise it for deep zooms)', number('iter'), 300)
  .option('-p, --palette <name>', `color palette: ${PALETTE_NAMES.join(', ')}`, 'fire')
  .option('-w, --width <cols>', 'terminal width to draw (default: your terminal)', number('width'))
  .option('-o, --out <file>', 'write an image instead (.png via pngjs; .webp, .jpg, .avif via sharp)')
  .option('-s, --size <WxH>', 'image size for --out', parseSize, { width: 1200, height: 800 })
  .parse();

const opts = program.opts();
if (!PALETTE_NAMES.includes(opts.palette)) program.error(`unknown palette "${opts.palette}" (choose ${PALETTE_NAMES.join(', ')})`);
const maxIter = Math.round(opts.iter);

if (opts.out) await renderImage();
else renderTerminal();

function renderTerminal() {
  // Each character cell shows TWO pixels: the upper half-block's foreground is the top pixel and the
  // cell background is the bottom one. Terminal cells are ~2x taller than wide, so that makes pixels square.
  const width = Math.round(opts.width ?? Math.min(process.stdout.columns || 100, 160));
  const rows = Math.max(8, Math.round(width * 0.36));
  const view = { width, height: rows * 2, center: opts.center, zoom: opts.zoom };
  const grid = render(view, maxIter);

  if (chalk.level < 3) console.error('note: your terminal does not report true color; colors are approximated');
  const lines = [];
  for (let r = 0; r < rows; r++) {
    let line = '';
    for (let x = 0; x < width; x++) {
      const top = colorAt(grid[(2 * r) * width + x], opts.palette);
      const bottom = colorAt(grid[(2 * r + 1) * width + x], opts.palette);
      line += chalk.rgb(...top).bgRgb(...bottom)('▀');
    }
    lines.push(line);
  }
  console.log(lines.join('\n'));
  console.log(chalk.dim(`center ${opts.center.toString()}  zoom ${opts.zoom}x  ${maxIter} iterations  palette ${opts.palette}`));
}

async function renderImage() {
  const { width, height } = opts.size;
  const view = { width, height, center: opts.center, zoom: opts.zoom };

  const bar = new cliProgress.SingleBar(
    { format: `rendering ${width}x${height} |{bar}| {percentage}% | {eta_formatted} left`, hideCursor: true },
    cliProgress.Presets.shades_classic,
  );
  bar.start(height, 0);
  const grid = render(view, maxIter, (row) => bar.update(row + 1));
  bar.stop();

  const rgba = Buffer.alloc(width * height * 4);
  for (let i = 0; i < grid.length; i++) {
    const [r, g, b] = colorAt(grid[i], opts.palette);
    rgba[i * 4] = r; rgba[i * 4 + 1] = g; rgba[i * 4 + 2] = b; rgba[i * 4 + 3] = 255;
  }

  const ext = extname(opts.out).toLowerCase();
  if (ext === '.png') {
    const png = new PNG({ width, height });
    rgba.copy(png.data);
    writeFileSync(opts.out, PNG.sync.write(png));
  } else if (['.webp', '.jpg', '.jpeg', '.avif'].includes(ext)) {
    // sharp is a native image library; it is only loaded when needed.
    const { default: sharp } = await import('sharp');
    await sharp(rgba, { raw: { width, height, channels: 4 } }).toFile(opts.out);
  } else {
    program.error(`unsupported image type "${ext}" (use .png, .webp, .jpg or .avif)`);
  }
  console.log(chalk.green(`wrote ${opts.out}`), chalk.dim(`(${width}x${height}, ${maxIter} iterations)`));
}
