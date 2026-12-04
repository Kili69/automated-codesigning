import { ManagedIdentityCredential } from "@azure/identity";
import { BlobObjectStore } from "../cloud/store.js";
import { AuthenticodeSigner } from "./authenticode.js";
import { readSigningConfig } from "./config.js";
import { probeSigning } from "./probe.js";

const config = readSigningConfig(process.env);
const credential = new ManagedIdentityCredential({ clientId: config.clientId });
const report = await probeSigning(new BlobObjectStore(config.storage, credential),
  new AuthenticodeSigner(config.vaultUri, credential), config.principalId);
console.log(JSON.stringify(report));
