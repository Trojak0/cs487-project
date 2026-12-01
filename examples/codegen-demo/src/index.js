// Uses its one dependency to generate code, then prints it.
const { generateClass, generateEnum } = require('taster-codegen');

console.log(generateClass('Point', ['x', 'y']));
console.log(generateEnum('Color', ['RED', 'GREEN', 'BLUE']));
