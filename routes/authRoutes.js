import { Router } from "express";
import authLimiter from "../middleware/rateLimiter.js";
import { forgotPassword, confirmReset, } from "../controllers/authController.js";


const router = Router();

router.post("/forgot-password", authLimiter, forgotPassword);
router.post("/confirm-reset", authLimiter, confirmReset);

export default router;
