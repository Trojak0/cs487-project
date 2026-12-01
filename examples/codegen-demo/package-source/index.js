// A tiny code generator. Pure string work: no files, no network, no processes.
const IDENT = /^[A-Za-z_$][\w$]*$/;
const check = (what, s) => { if (!IDENT.test(s)) throw new Error(`${what} is not a valid identifier: ${s}`); return s; };

/** generateClass('Point', ['x', 'y']) -> JavaScript source of a class that stores its constructor arguments. */
function generateClass(name, fields) {
  check('class name', name);
  fields.forEach((f) => check('field name', f));
  const assigns = fields.map((f) => `    this.${f} = ${f};`).join('\n');
  return `class ${name} {\n  constructor(${fields.join(', ')}) {\n${assigns}\n  }\n}\n`;
}

/** generateEnum('Color', ['RED', 'GREEN']) -> JavaScript source of a frozen enum object. */
function generateEnum(name, values) {
  check('enum name', name);
  values.forEach((v) => check('enum value', v));
  return `const ${name} = Object.freeze({\n${values.map((v) => `  ${v}: '${v}',`).join('\n')}\n});\n`;
}

module.exports = { generateClass, generateEnum };
