import { QueueClient } from "@azure/storage-queue";
import { createHash } from "node:crypto";
import type { TokenCredential } from "@azure/identity";

export interface AnalysisMessage {
  id: string;
  receipt: string;
  text: string;
  attempts: number;
}
export interface AnalysisQueue {
  send(id: string): Promise<void>;
  receive(): Promise<AnalysisMessage | undefined>;
  complete(message: AnalysisMessage): Promise<void>;
  defer(message: AnalysisMessage, seconds?: number): Promise<void>;
  quarantine(message: AnalysisMessage, error: string): Promise<void>;
}
export function encodePoisonMessage(message: AnalysisMessage, error: string): string {
  return JSON.stringify({
    messageId: message.id, body: message.text.slice(0, 2000), bodyTruncated: message.text.length > 2000,
    bodySha256: createHash("sha256").update(message.text).digest("hex"),
    attempts: message.attempts, error: error.slice(0, 2000), errorTruncated: error.length > 2000,
    quarantinedAt: new Date().toISOString(),
  });
}
export class AzureAnalysisQueue implements AnalysisQueue {
  private readonly client: QueueClient;
  private readonly poison: QueueClient;
  constructor(account: string, queue: string, credential: TokenCredential) {
    this.client = new QueueClient(`https://${account}.queue.core.windows.net/${queue}`, credential, { retryOptions: { maxTries: 3 } });
    this.poison = new QueueClient(`https://${account}.queue.core.windows.net/${queue}-poison`, credential, { retryOptions: { maxTries: 3 } });
  }
  async send(id: string): Promise<void> {
    await this.client.sendMessage(id, { abortSignal: AbortSignal.timeout(15000) });
  }
  async receive(): Promise<AnalysisMessage | undefined> {
    const response = await this.client.receiveMessages({
      numberOfMessages: 1, visibilityTimeout: 3600, abortSignal: AbortSignal.timeout(15000),
    });
    const item = response.receivedMessageItems[0];
    return item ? { id: item.messageId, receipt: item.popReceipt, text: item.messageText, attempts: item.dequeueCount } : undefined;
  }
  async complete(message: AnalysisMessage): Promise<void> {
    await this.client.deleteMessage(message.id, message.receipt, { abortSignal: AbortSignal.timeout(15000) });
  }
  async defer(message: AnalysisMessage, seconds = 30): Promise<void> {
    await this.client.updateMessage(message.id, message.receipt, undefined, seconds, { abortSignal: AbortSignal.timeout(15000) });
  }
  async quarantine(message: AnalysisMessage, error: string): Promise<void> {
    await this.poison.sendMessage(encodePoisonMessage(message, error), { abortSignal: AbortSignal.timeout(15000) });
    await this.complete(message);
  }
}
