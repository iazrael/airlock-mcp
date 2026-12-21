import { parentPort, workerData } from "node:worker_threads";
import { searchText } from "./fsTools.js";
import { BridgeError } from "../security/pathGuard.js";

try {
  parentPort!.postMessage({ result: searchText(workerData.ctx, workerData.input) });
} catch (error) {
  if (!(error instanceof BridgeError)) throw error;
  parentPort!.postMessage({ code: error.code, message: error.message.slice(error.code.length + 2) });
}
