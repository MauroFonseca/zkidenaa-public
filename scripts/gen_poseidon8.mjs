import { createCode } from './node_modules/circomlibjs/src/poseidon_gencontract.js';

const c = createCode(8); // Poseidon t=9, 8 inputs
const runtimeHex = '0x' + c.code.map(b => b.toString(16).padStart(2, '0')).join('');
console.log('runtime_size_bytes:', c.code.length);
console.log('runtime_hex:', runtimeHex);
