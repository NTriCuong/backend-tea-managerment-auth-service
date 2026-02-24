import express from 'express';
import {
  createAccount,
  updateAccountStatus,
  requestOtpChangePasswordController,
  confirmOtpChangePasswordController,
  resetPasswordDefauth,
  login,
  logout,
  refresh
} from '../controllers/authControllers.js';
import {verifyAccessToken, requireAdmin} from '../controllers/verifyAccessToken.js';

const router = express.Router();

// Tạo tài khoản mới
router.post('/',verifyAccessToken, requireAdmin, createAccount);

// Cập nhật trạng thái tài khoản (Active / Inactive)
router.put('/status',verifyAccessToken, requireAdmin, updateAccountStatus);

// Đổi mật khẩu (user tự đổi, cần oldPassword + newPassword)
router.post("/change-password/request-otp", requestOtpChangePasswordController);
router.post("/change-password/confirm", confirmOtpChangePasswordController);


// Reset mật khẩu về default (DH52200424)
router.post('/reset-password', resetPasswordDefauth);

// login 
router.post('/login', login);

// logout
router.post('/logout', logout);

// Refresh token → cấp access token mới
router.post('/refresh', refresh);


export default router;
