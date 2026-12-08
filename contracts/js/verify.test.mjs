// verify.test.mjs -- compile contracts/StatefulVerifier.sol with solc and
// run every case of contracts/test/vectors.json against the contract's
// runtime code on a real EVM (@ethereumjs/vm), comparing the verdict with
// the Python model's and recording the execution gas.
//
// The vectors were made by contracts/gen_vectors.py from fpga/py/model.py,
// the same reference the FPGA lanes are checked against.
//
//     cd contracts/js && npm install && node verify.test.mjs

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import solc from "solc";
import { createVM } from "@ethereumjs/vm";
import { Common, Mainnet } from "@ethereumjs/common";
import { Interface } from "ethers";
import {
  createAccount, createAddressFromString, hexToBytes,
} from "@ethereumjs/util";

const HERE = dirname(fileURLToPath(import.meta.url));
const SOL = join(HERE, "..", "StatefulVerifier.sol");
const VECTORS = join(HERE, "..", "test", "vectors.json");

// ---- compile -------------------------------------------------------------

const input = {
  language: "Solidity",
  sources: { "StatefulVerifier.sol": { content: readFileSync(SOL, "utf8") } },
  settings: {
    // viaIR: the flat parameter list needs it (stack too deep otherwise);
    // the same setting any deployment of this contract uses.
    viaIR: true,
    optimizer: { enabled: true, runs: 10000 },
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"] } },
  },
};
const compiled = JSON.parse(solc.compile(JSON.stringify(input)));
if (compiled.errors) {
  const fatal = compiled.errors.filter((e) => e.severity === "error");
  if (fatal.length) {
    console.error(fatal.map((e) => e.formattedMessage).join("\n"));
    process.exit(1);
  }
}
const contract = compiled.contracts["StatefulVerifier.sol"].StatefulVerifier;
const runtimeHex = contract.evm.deployedBytecode.object;
const runtime = hexToBytes(runtimeHex.startsWith("0x") ? runtimeHex : "0x" + runtimeHex);
const iface = new Interface(contract.abi);
console.log("compiled StatefulVerifier.sol (%d bytes runtime code, optimizer 10000 runs)",
  runtime.length);

// ---- the calldata, encoded by the contract's own ABI (ethers) -------

function encodeVerify(v) {
  return hexToBytes(iface.encodeFunctionData("verify", [
    v.pkSeed, v.sfRoot, v.slRoot, v.R, v.message,
    v.counter, BigInt(v.leafIndex), v.leafHeight,
    v.chains, v.path,
  ]));
}

// ---- run on a real EVM ----------------------------------------------------

const CALLER = createAddressFromString("0x0000000000000000000000000000000000000001");
const TARGET = createAddressFromString("0x0000000000000000000000000000000000000002");

const common = new Common({ chain: Mainnet, hardfork: "cancun" });
const vm = await createVM({ common });
await vm.stateManager.putCode(TARGET, runtime);
await vm.stateManager.putAccount(
  CALLER,
  createAccount({ balance: 10n ** 18n, nonce: 0n }),
);

const calldataCost = (data) => {
  let c = 21000; // the intrinsic part of a transaction
  for (const b of data) c += b === 0 ? 4 : 16;
  return c;
};

const vectors = JSON.parse(readFileSync(VECTORS, "utf8"));
let errors = 0;
console.log("%d cases from %s\n", vectors.length, VECTORS);
for (const v of vectors) {
  const data = encodeVerify(v);
  const res = await vm.evm.runCall({
    caller: CALLER,
    to: TARGET,
    code: runtime,          // runCall executes the code it is given
    data,
    gasLimit: 20_000_000n,
    gasPrice: 0n,
    value: 0n,
  });
  const ret = res.execResult.returnValue;
  const ok = ret.length === 32 && ret[31] === 1;
  const gas = Number(res.execResult.executionGasUsed); // execution only, no intrinsic cost
  const txGas = calldataCost(data) + gas;             // what a transaction would cost, all in
  const pass = ok === v.valid;
  if (!pass) errors += 1;
  console.log("%s %s | want %s got %s | %d gas (%d as a transaction) | path %d",
    pass ? "ok  " : "FAIL", v.note, v.valid, ok, gas, txGas, v.path.length);
}

if (errors === 0) {
  console.log("\nETH PASS: every case matched the model");
} else {
  console.log("\nETH FAIL: %d mismatches", errors);
  process.exit(1);
}
