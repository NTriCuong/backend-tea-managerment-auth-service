import {
  postAccount,
  putAccountStatus,
  getAccountByUserName,
  changePassword,
  saveRefreshTokenToDB,
  getRefreshTokenByUserName,
  deleteRefreshTokenByUserName,
} from "../models/authModels.js";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import crypto from "crypto";
import dotenv from "dotenv";
// đọc biến môi trường từ file .env.auth
dotenv.config({
  path: ".env.auth",
});

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN;

// JWT FUNCTIONS
const signAccessToken = (payload) => {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
};

const signRefreshToken = () => {
  return crypto.randomBytes(64).toString("hex");
};

// CREATE ACCOUNT
const createAccount = async (req, res) => {
  try {
    const { staffCode, userName, password } = req.body;

    if (!staffCode || !userName || !password) {
      return res
        .status(400)
        .json({ message: "Thiếu staffCode, userName hoặc password" });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const result = await postAccount(staffCode, userName, passwordHash);

    return res.status(201).json({
      message: "Tạo tài khoản thành công",
      insertId: result.insertId,
    });
  } catch (error) {
    console.error("Error in createAccount:", error);
    return res.status(500).json({ message: "Server error: " + error.message });
  }
};

// UPDATE ACCOUNT STATUS
const updateAccountStatus = async (req, res) => {
  try {
    const { staffCode, status } = req.body;
    console.log(
      "staffCode:",
      `"${staffCode}"`,
      "length:",
      staffCode.length,
      "hex:",
      Buffer.from(staffCode).toString("hex")
    );

    if (!staffCode || !status) {
      return res.status(400).json({
        message: "Thiếu staffCode hoặc status",
      });
    }

    const allowedStatus = ["Active", "Inactive"];
    if (!allowedStatus.includes(status)) {
      return res.status(400).json({
        message: "Status không hợp lệ, chỉ được 'Active' hoặc 'Inactive'",
      });
    }
    const result = await putAccountStatus(staffCode, status);
    if (result.affectedRows === 0) {
      return res.status(404).json({
        message: "Không tìm thấy tài khoản với Staff_code này",
      });
    }

    return res.status(200).json({
      message: "Cập nhật trạng thái tài khoản thành công",
      staffCode,
      status,
    });
  } catch (error) {
    console.error("Error in updateAccountStatus:", error);
    return res.status(500).json({ message: "Server error: " + error.message });
  }
};

// RESET PASSWORD TO DEFAULT
const resetPasswordDefauth = async (req, res) => {
  try {
    const { staffCode, userName } = req.body;

    if (!userName) {
      return res.status(400).json({
        message: "Thiếu user name",
      });
    }

    const accounts = await getAccountByUserName(userName);
    if (accounts.length === 0) {
      return res.status(404).json({
        message: "Không tìm thấy tài khoản với User_name này",
      });
    }

    const defaultPassword = "DH52200424";
    const newHashPassword = await bcrypt.hash(defaultPassword, 10);
    const result = await changePassword(staffCode, newHashPassword);

    if (result.affectedRows === 0) {
      return res.status(500).json({
        message: "Reset mật khẩu thất bại",
      });
    }

    return res.status(200).json({
      message: "Reset mật khẩu thành công",
      staffCode,
      defaultPassword,
    });
  } catch (error) {
    console.error("Error in resetPasswordController:", error);
    return res.status(500).json({
      message: "Server error: " + error.message,
    });
  }
};

// CHANGE PASSWORD
const changePasswordController = async (req, res) => {
  try {
    const { staffCode, oldPassword, newPassword, userName } = req.body;

    if (!staffCode || !oldPassword || !newPassword) {
      return res.status(400).json({
        message: "Thiếu staffCode, oldPassword hoặc newPassword",
      });
    }

    const accounts = await getAccountByUserName(userName);
    if (accounts.length === 0) {
      return res.status(404).json({
        message: "Không tìm thấy tài khoản với User_name này",
      });
    }

    const account = accounts[0];

    const isMatch = await bcrypt.compare(oldPassword, account.Hash_password);
    if (!isMatch) {
      return res.status(400).json({
        message: "Mật khẩu cũ không chính xác",
      });
    }

    const newHashPassword = await bcrypt.hash(newPassword, 10);
    const result = await changePassword(staffCode, newHashPassword);

    if (result.affectedRows === 0) {
      return res.status(500).json({
        message: "Đổi mật khẩu thất bại",
      });
    }

    return res.status(200).json({
      message: "Đổi mật khẩu thành công",
      staffCode,
    });
  } catch (error) {
    console.error("Error in changePasswordController:", error);
    return res.status(500).json({ message: "Server error: " + error.message });
  }
};

// LOGIN
const login = async (req, res) => {
  try {
    const { userName, password } = req.body;
    const accounts = await getAccountByUserName(userName);
    if (accounts.length === 0) {
      return res.status(401).json({
        message: "Sai tài khoản hoặc mật khẩu",
      });
    }

    const account = accounts[0];

    if (account.Status === "Inactive") {
      return res.status(403).json({
        message: "Tài khoản đã bị khóa",
      });
    }

    const isMatch = await bcrypt.compare(password, account.Hash_password);
    if (!isMatch) {
      return res.status(401).json({
        message: "Sai tài khoản hoặc mật khẩu",
      });
    }

    const payload = {
      userName: account.User_name,
      staffCode: account.Staff_code,
      status: account.Status,
      roleId: account.Role_id,
      role: account.role,
    };

    const accessToken = signAccessToken(payload);
    const refreshToken = signRefreshToken();
    const refreshTokenHash = await bcrypt.hash(refreshToken, 10);

    const expiresAt = new Date(Date.now() + 15 * 24 * 60 * 60 * 1000); // 15 ngày

    await saveRefreshTokenToDB(account.User_name, refreshTokenHash, expiresAt);

    return res.status(200).json({
      message: "Đăng nhập thành công",
      accessToken,
      refreshToken,
      user: payload,
    });
  } catch (error) {
    console.error("Error in login:", error);
    return res.status(500).json({
      message: "Server error: " + error.message,
    });
  }
};

// LOGOUT
const logout = async (req, res) => {
  try {
    const { userName } = req.body;
    if (!userName) return res.status(400).json({ message: "Thiếu userName" });

    await deleteRefreshTokenByUserName(userName);

    return res.status(200).json({ message: "Đăng xuất thành công" });
  } catch (error) {
    console.error("Error in logout:", error);
    return res.status(500).json({ message: "Server error: " + error.message });
  }
};

const refresh = async (req, res) => {
  try {
    // Lấy refresh token từ header Authorization
    const authHeader = req.headers["authorization"];
    const tokenFromHeader = authHeader?.startsWith("Bearer ") // tách lấy token
      ? authHeader.split(" ")[1]
      : null;

    const refreshToken = tokenFromHeader;
    const { userName } = req.body;

    if (!refreshToken || !userName) {
      return res.status(400).json({
        message: "Thiếu refresh token hoặc userName",
      });
    }

    // Lấy refresh token hash từ DB
    const refreshTokenHash = await getRefreshTokenByUserName(userName);

    if (!refreshTokenHash || !refreshTokenHash.refresh_token) {
      return res.status(401).json({
        message: "Refresh token không tồn tại",
      });
    }

    const savedHash = refreshTokenHash.refresh_token;
    const expiresAt = refreshTokenHash.refresh_token_expire;

    //Kiểm tra refresh token hết hạn
    if (new Date() > new Date(expiresAt)) {
      await deleteRefreshTokenByUserName(userName); // xoá token cũ luôn
      return res.status(401).json({
        message: "Refresh token đã hết hạn, vui lòng đăng nhập lại",
      });
    }
    //So sánh refresh token từ client gửi đến và token đã hash ở db
    const isValid = await bcrypt.compare(refreshToken, savedHash);

    if (!isValid) {
      return res.status(401).json({
        message: "Refresh token không hợp lệ",
      });
    }

    //Tạo access token mới
    const newAccessToken = signAccessToken({ userName });

    // (optional nhưng nên làm) Rotate refresh token
    const newRefreshToken = signRefreshToken();
    const newRefreshHash = await bcrypt.hash(newRefreshToken, 10);
    const newExpireAt = new Date(Date.now() + 15 * 24 * 60 * 60 * 1000); // 15 ngày hết hạng

    await saveRefreshTokenToDB(userName, newRefreshHash, newExpireAt);

    return res.status(200).json({
      message: "Cấp access token mới thành công",
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
    });
  } catch (error) {
    console.error("Error in refresh:", error);
    return res.status(500).json({
      message: "Server error: " + error.message,
    });
  }
};

export {
  createAccount,
  updateAccountStatus,
  changePasswordController,
  resetPasswordDefauth,
  login,
  logout,
  refresh,
};
