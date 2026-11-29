// A bundled, static list of popular npm package names: the targets a typosquatter imitates.
//
// SNAPSHOT, NOT LIVE DATA. Written from knowledge of the npm registry's most-downloaded and most-depended-on
// packages as of 2025-2026 (the kind of list that npm's own "most depended upon" pages and download-count
// rankings produce). It is not fetched, not ranked by exact download count, and will go stale. That is a
// deliberate trade: stage 2 must work offline and deterministically (tests, the sandbox host with no egress).
// docs/design-metadata.md says how live registry data could replace it later.
//
// Why this list is also a FALSE-POSITIVE shield: an exact match is never a typosquat, so every popular
// package that sits close to another popular package (preact/react, colors/color, uuid/node-uuid,
// babel-core/@babel/core, yamljs/yaml) must be in here, or the legitimate one gets flagged as a copy of its
// neighbour. When the benign run in docs/live-runs/metadata.md shows a false positive caused by a missing
// legitimate name, the fix is to add the name here, with the run as the reason.
//
// Order is roughly "more popular first". When a suspicious name is equally close to two entries, the earlier
// one is reported, which is usually the one the attacker meant.

export const POPULAR = [
  // --- the very top: utilities everything depends on ---
  'lodash', 'react', 'chalk', 'tslib', 'debug', 'commander', 'semver', 'axios', 'express', 'typescript',
  'react-dom', 'ms', 'uuid', 'glob', 'minimatch', 'yargs', 'fs-extra', 'moment', 'inherits', 'safe-buffer',
  'readable-stream', 'string_decoder', 'supports-color', 'ansi-styles', 'ansi-regex', 'strip-ansi', 'color-convert',
  'color-name', 'has-flag', 'escape-string-regexp', 'string-width', 'wrap-ansi', 'emoji-regex', 'is-fullwidth-code-point',
  'cliui', 'y18n', 'yargs-parser', 'camelcase', 'decamelize', 'mkdirp', 'rimraf', 'once', 'wrappy', 'inflight',
  'brace-expansion', 'balanced-match', 'concat-map', 'path-is-absolute', 'fs.realpath', 'graceful-fs', 'lru-cache',
  'yallist', 'minipass', 'signal-exit', 'cross-spawn', 'which', 'isexe', 'path-key', 'shebang-command',
  'shebang-regex', 'source-map', 'source-map-support', 'buffer-from', 'core-util-is', 'isarray', 'process-nextick-args',
  'util-deprecate', 'safer-buffer', 'iconv-lite', 'mime', 'mime-types', 'mime-db', 'qs', 'ws', 'cookie', 'bluebird',
  'async', 'underscore', 'classnames', 'prop-types', 'object-assign', 'loose-envify', 'js-tokens', 'scheduler',
  'dotenv', 'colors', 'color', 'colorette', 'picocolors', 'kleur', 'ora', 'inquirer', 'prompts', 'enquirer',
  'minimist', 'meow', 'cac', 'arg', 'chokidar', 'picomatch', 'micromatch', 'fast-glob', 'globby', 'anymatch',
  'braces', 'fill-range', 'to-regex-range', 'is-number', 'is-glob', 'is-extglob', 'glob-parent', 'normalize-path',
  'readdirp', 'binary-extensions', 'is-binary-path', 'fsevents', 'node-fetch', 'cross-fetch', 'isomorphic-fetch',
  'whatwg-url', 'tr46', 'webidl-conversions', 'form-data', 'combined-stream', 'delayed-stream', 'asynckit',
  'follow-redirects', 'proxy-from-env', 'agent-base', 'https-proxy-agent', 'http-proxy-agent', 'socks-proxy-agent',
  'socks', 'ip-address', 'request', 'got', 'superagent', 'undici', 'ky', 'node-gyp', 'node-addon-api', 'nan',
  'bindings', 'prebuild-install', 'detect-libc', 'node-pre-gyp', 'cross-env', 'npm-run-all', 'concurrently',
  'nodemon', 'pm2', 'forever', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'crypto-js', 'jose', 'passport', 'helmet',
  'cors', 'body-parser', 'morgan', 'compression', 'cookie-parser', 'express-session', 'multer', 'busboy',
  'serve-static', 'finalhandler', 'send', 'etag', 'fresh', 'depd', 'http-errors', 'statuses', 'on-finished',
  'content-type', 'content-disposition', 'accepts', 'negotiator', 'type-is', 'raw-body', 'bytes', 'vary',
  'encodeurl', 'escape-html', 'parseurl', 'path-to-regexp', 'merge-descriptors', 'methods', 'range-parser',
  'koa', 'koa-router', 'hapi', 'fastify', 'restify', 'socket.io', 'socket.io-client', 'mongoose', 'mongodb',
  'mysql', 'mysql2', 'pg', 'redis', 'ioredis', 'sqlite3', 'better-sqlite3', 'sequelize', 'typeorm', 'knex',
  'prisma', 'graphql', 'apollo-server', 'zod', 'yup', 'joi', 'ajv', 'validator', 'class-validator',
  'date-fns', 'dayjs', 'luxon', 'moment-timezone', 'immutable', 'immer', 'ramda', 'rxjs', 'eventemitter3',
  'events', 'buffer', 'process', 'util', 'assert', 'path', 'url', 'punycode', 'querystring', 'stream-browserify',
  'core-js', 'regenerator-runtime', '@babel/runtime', 'tar', 'archiver', 'adm-zip', 'jszip', 'yauzl', 'yazl',
  'pako', 'zlib', 'xml2js', 'fast-xml-parser', 'cheerio', 'jsdom', 'htmlparser2', 'marked', 'markdown-it',
  'handlebars', 'ejs', 'pug', 'mustache', 'nunjucks', 'js-yaml', 'yaml', 'yamljs', 'json5', 'toml', 'ini',
  'csv-parse', 'papaparse', 'sharp', 'jimp', 'canvas', 'pngjs', 'puppeteer', 'playwright', 'selenium-webdriver',
  'cli-progress', 'progress', 'cli-table3', 'boxen', 'figlet', 'log-symbols', 'cli-spinners', 'cli-cursor',
  'winston', 'pino', 'bunyan', 'log4js', 'loglevel', 'nanoid', 'shortid', 'uuid-random', 'node-uuid',
  'deepmerge', 'lodash.merge', 'lodash.get', 'lodash.set', 'lodash.debounce', 'lodash.throttle', 'lodash.clonedeep',
  'lodash.isequal', 'lodash-es', 'fast-deep-equal', 'deep-equal', 'fast-json-stable-stringify', 'json-schema-traverse',
  'uri-js', 'clone', 'extend', 'xtend', 'object-hash', 'p-limit', 'p-map', 'p-queue', 'p-retry', 'retry', 'execa',
  'shelljs', 'open', 'opn', 'tmp', 'temp', 'del', 'make-dir', 'find-up', 'locate-path', 'pkg-dir', 'resolve',
  'resolve-from', 'import-fresh', 'cosmiconfig', 'env-paths', 'os-tmpdir', 'ip', 'portfinder', 'get-port',
  'http-proxy', 'http-proxy-middleware', 'ssri', 'cacache', 'pacote', 'tar-stream', 'tar-fs', 'pump', 'end-of-stream',
  'through', 'through2', 'duplexify', 'stream-shift', 'split2', 'concat-stream', 'event-stream', 'JSONStream',
  'jsonparse', 'big.js', 'bignumber.js', 'bn.js', 'decimal.js', 'complex.js', 'mathjs', 'numeral', 'accounting',
  'qrcode', 'qrcode-terminal', 'node-forge', 'elliptic', 'ethers', 'web3', 'bitcoinjs-lib', 'tweetnacl',
  'discord.js', 'telegraf', 'node-telegram-bot-api', 'twilio', 'stripe', 'aws-sdk', 'firebase', 'firebase-admin',
  'googleapis', 'openai', 'electron', 'electron-builder', 'electron-updater', 'nodemailer', 'node-cron', 'cron',
  'bull', 'bullmq', 'amqplib', 'kafkajs', 'grpc', 'protobufjs', 'long', 'chai', 'mocha', 'jest', 'jasmine',
  'karma', 'sinon', 'nock', 'supertest', 'vitest', 'ava', 'tap', 'nyc', 'istanbul', 'c8', 'cypress',
  'eslint', 'prettier', 'stylelint', 'husky', 'lint-staged', 'standard', 'jshint', 'tslint', 'eslint-config-prettier',
  'eslint-plugin-react', 'eslint-plugin-import', 'eslint-plugin-prettier', 'eslint-plugin-jsx-a11y',
  'eslint-plugin-react-hooks', 'webpack', 'webpack-cli', 'webpack-dev-server', 'rollup', 'vite', 'esbuild',
  'parcel', 'browserify', 'gulp', 'grunt', 'grunt-cli', 'gulp-cli', 'babel-core', 'babel-cli', 'babel-loader', 'babel-preset-env',
  'babel-eslint', 'babel-jest', 'babel-runtime', 'ts-node', 'ts-loader', 'tsx', 'terser', 'uglify-js',
  'uglify-es', 'clean-css', 'postcss', 'autoprefixer', 'tailwindcss', 'sass', 'node-sass', 'less', 'stylus',
  'css-loader', 'style-loader', 'sass-loader', 'file-loader', 'url-loader', 'html-webpack-plugin',
  'mini-css-extract-plugin', 'copy-webpack-plugin', 'dotenv-webpack', 'react-router', 'react-router-dom',
  'react-redux', 'redux', 'redux-thunk', 'redux-saga', '@reduxjs/toolkit', 'mobx', 'zustand', 'react-query',
  'swr', 'styled-components', 'emotion', 'react-is', 'react-native', 'react-scripts', 'create-react-app', 'next',
  'nuxt', 'gatsby', 'preact', 'vue', 'vue-router', 'vuex', 'pinia', 'svelte', 'angular', 'jquery', 'backbone',
  'ember-cli', 'd3', 'chart.js', 'three', 'leaflet', 'highlight.js', 'prismjs', 'bootstrap', 'font-awesome',
  'material-ui', 'antd', 'formik', 'react-hook-form', 'framer-motion', 'lottie-web', 'socket.io-parser',
  'npm', 'yarn', 'pnpm', 'npx', 'corepack', 'lerna', 'nx', 'turbo', 'serve', 'http-server',
  'live-server', 'browser-sync', 'faker', '@faker-js/faker', 'chance', 'is-promise', 'is-stream', 'is-plain-obj',
  'kind-of', 'isobject', 'is-plain-object', 'has', 'hasown', 'function-bind', 'get-intrinsic', 'call-bind',
  'define-properties', 'object-keys', 'es-abstract', 'side-channel', 'set-function-length', 'gopd', 'has-symbols',
  'chalk-template', 'cli-boxes', 'ansi-escapes', 'type-fest', 'escalade', 'get-caller-file', 'require-directory',
  'tinyglobby', 'fdir', 'nopt', 'abbrev', 'ignore', 'npm-package-arg', 'hosted-git-info', 'validate-npm-package-name',
  'spdx-correct', 'spdx-expression-parse', 'spdx-license-ids', 'spdx-exceptions', 'diff', 'cssesc', 'he',
  'entities', 'domhandler', 'domutils', 'dom-serializer', 'css-select', 'css-what', 'nth-check', 'boolbase',
  'node-releases', 'caniuse-lite', 'browserslist', 'electron-to-chromium', 'update-browserslist-db',
  // --- popular scoped packages (scope confusion targets) ---
  '@babel/core', '@babel/cli', '@babel/preset-env', '@babel/preset-react', '@babel/preset-typescript',
  '@babel/parser', '@babel/traverse', '@babel/types', '@babel/generator', '@babel/template', '@babel/code-frame',
  '@babel/helper-plugin-utils', '@babel/plugin-transform-runtime', '@babel/register', '@babel/eslint-parser',
  '@types/node', '@types/react', '@types/react-dom', '@types/express', '@types/jest', '@types/lodash',
  '@typescript-eslint/parser', '@typescript-eslint/eslint-plugin', '@angular/core', '@angular/common',
  '@angular/cli', '@vue/cli', '@vitejs/plugin-react', '@testing-library/react', '@testing-library/jest-dom',
  '@testing-library/user-event', '@emotion/react', '@emotion/styled', '@mui/material', '@mui/icons-material',
  '@tanstack/react-query', '@aws-sdk/client-s3', '@google-cloud/storage', '@nestjs/core', '@nestjs/common',
  '@sentry/node', '@sentry/browser', '@octokit/rest', '@prisma/client', '@actions/core',
  '@actions/github', '@grpc/grpc-js', '@swc/core', '@rollup/plugin-node-resolve',
  '@rollup/plugin-commonjs', '@jest/core', '@eslint/js',
  '@nodelib/fs.stat', '@nodelib/fs.walk',
  '@colors/colors', '@ethersproject/providers', '@solana/web3.js', '@discordjs/rest',
];

/** The scopes of the popular scoped packages. Names published under these are owned by those organizations. */
export const POPULAR_SCOPES = [...new Set(POPULAR.filter((n) => n.startsWith('@')).map((n) => n.slice(1, n.indexOf('/'))))];
