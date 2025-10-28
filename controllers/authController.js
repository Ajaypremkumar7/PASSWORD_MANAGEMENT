import dotenv from "dotenv";
import Joi from "joi";
import {
  ForgotPasswordCommand,
  ConfirmForgotPasswordCommand,
  ChangePasswordCommand,
  GetUserCommand,
} from "@aws-sdk/client-cognito-identity-provider";

import { cognitoClient, COGNITO_CLIENT_ID, getSecretHash } from "../config/cognito.js";
import pool from "../config/db.js";

dotenv.config();

const forgotSchema = Joi.object({
  username: Joi.string().email().required(),
});

const confirmResetSchema = Joi.object({
  username: Joi.string().email().required(),
  confirmationCode: Joi.string().min(4).required(),
  newPassword: Joi.string().min(8).required(),
});

async function updateLastPasswordChange(username) {
  if (!username) return;
  try {
    await pool.execute("UPDATE users SET last_password_change = NOW() WHERE username = ?", [
      username,
    ]);
  } catch (err) {
    console.error("DB update warning:", err.message || err);
  }
}

// forgot-password
export const forgotPassword = async (req, res) => {
  try {
    const { error, value } = forgotSchema.validate(req.body);
    if (error) return res.status(400).json({ error: error.details[0].message });

    const { username } = value;
    const secretHash = getSecretHash(username);

    const params = {
      ClientId: COGNITO_CLIENT_ID,
      Username: username,
    };
    if (secretHash) params.SecretHash = secretHash;

    await cognitoClient.send(new ForgotPasswordCommand(params));

    res.json({
      message: "If the account exists, a confirmation code has been sent.",
    });
  } catch (err) {
    console.error("ForgotPassword error:", err.name || err.message);
    res.json({
      message: "If the account exists, a confirmation code has been sent.",
    });
  }
};

// confirm-reset
export const confirmReset = async (req, res) => {
  try {
    const { error, value } = confirmResetSchema.validate(req.body);
    if (error) return res.status(400).json({ error: error.details[0].message });

    const { username, confirmationCode, newPassword } = value;
    const secretHash = getSecretHash(username);

    const params = {
      ClientId: COGNITO_CLIENT_ID,
      Username: username,
      ConfirmationCode: confirmationCode,
      Password: newPassword,
    };
    if (secretHash) params.SecretHash = secretHash;

    await cognitoClient.send(new ConfirmForgotPasswordCommand(params));
    await updateLastPasswordChange(username);

    res.json({ message: "Password reset successful." });
  } catch (err) {
    console.error("ConfirmReset error:", err.name || err.message);

    const name = err?.name;
    if (name === "CodeMismatchException")
      return res.status(400).json({ error: "Invalid confirmation code." });
    if (name === "ExpiredCodeException")
      return res.status(400).json({ error: "Code expired." });
    if (name === "InvalidPasswordException")
      return res.status(400).json({ error: "Password does not meet policy." });

    res.status(400).json({ error: "Could not reset password." });
  }
};


