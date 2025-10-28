import crypto from "crypto";
import dotenv from "dotenv";
import { CognitoIdentityProviderClient } from "@aws-sdk/client-cognito-identity-provider";

dotenv.config();

const region = process.env.AWS_REGION;

const cognitoClient = new CognitoIdentityProviderClient({
  region,
  credentials: process.env.AWS_ACCESS_KEY_ID
    ? {
        accessKeyId: process.env.AWS_ACCESS_KEY_ID,
        secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
      }
    : undefined,
});

export const COGNITO_CLIENT_ID = process.env.COGNITO_CLIENT_ID || null;

export function getSecretHash(username) {
  const clientSecret = process.env.COGNITO_CLIENT_SECRET;
  const clientId = process.env.COGNITO_CLIENT_ID;
  if (!clientSecret || !clientId || !username) return null;

  const hmac = crypto.createHmac("sha256", clientSecret);
  hmac.update(username + clientId);
  return hmac.digest("base64");
}

export { cognitoClient };
