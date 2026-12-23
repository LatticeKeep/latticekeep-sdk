import { TESTNET_FRIENDBOT_URL } from "../constants.js";
import { RpcError } from "../errors.js";

export interface FundbotResult {
  success: boolean;
  account: string;
}

export async function fundTestnetAccount(
  account: string,
  friendbotUrl?: string,
): Promise<FundbotResult> {
  const url = friendbotUrl ?? TESTNET_FRIENDBOT_URL;
  const requestUrl = `${url}?addr=${encodeURIComponent(account)}`;

  let response: Response;
  try {
    response = await fetch(requestUrl);
  } catch (err) {
    throw new RpcError(
      `Friendbot request failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (!response.ok) {
    const body = await response.text().catch(() => "");
    throw new RpcError(
      `Friendbot returned ${response.status}: ${body.slice(0, 200)}`,
    );
  }

  return { success: true, account };
}
