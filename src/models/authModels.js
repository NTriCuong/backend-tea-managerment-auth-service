import pool from "../config/config.js";

// tạo tài khoản
const postAccount = async (staffCode, userName, password) => {
  const [result] = await pool.query(
    "INSERT INTO ACCOUNTS (User_name, Hash_password, Staff_code) VALUES (?, ?, ?)",
    [userName, password, staffCode]
  );
  return result;
};

// cập nhật trạng thái tài khoản
const putAccountStatus = async (staffCode, status) => {
  const [result] = await pool.query(
    "UPDATE ACCOUNTS SET status = ? WHERE Staff_code = ?",
    [status, staffCode]
  );
  return result;
};
// lấy accounts theo userName
const getAccountByUserName = async (userName) => {
  const [rows] = await pool.query(
    `SELECT 
      a.User_name,
      a.Hash_password,
      a.Staff_code,
      a.Status,
      s.Role_id,
      r.Position AS role
    FROM ACCOUNTS a
    LEFT JOIN STAFFS s ON a.Staff_code = s.Staff_code
    LEFT JOIN ROLES r ON s.Role_id = r.Role_id
    WHERE a.User_name = ?
    LIMIT 1`,
    [userName]
  );
  return rows;
};

//luu refresh token
const saveRefreshTokenToDB = async (userName, hashedRefreshToken, expireAt) => {
  const [result] = await pool.query(
    "UPDATE ACCOUNTS SET refresh_token = ?, refresh_token_expire = ? WHERE User_name = ?",
    [hashedRefreshToken, expireAt, userName]
  );
  return result;
};

// lấy refresh token
const getRefreshTokenByUserName = async (userName) => {
  const [rows] = await pool.query(
    "SELECT refresh_token, refresh_token_expire FROM ACCOUNTS WHERE User_name = ?",
    [userName]
  );
  return rows[0];
};
// xoá refresh token
const deleteRefreshTokenByUserName = async (userName) => {
  const [rows] = await pool.query(
    "UPDATE ACCOUNTS SET refresh_token = ?,refresh_token_expire = ?  WHERE User_name = ?",
    [null, null, userName]
  );
  return rows[0];
};

// đổi mật khẩu, xác thực email 
 async function saveOtp(userCode, opt, expiresAt) {
  // giữ 1 OTP mới nhất cho mỗi user_code
  await pool.query(`DELETE FROM password_reset_otps WHERE user_code = ?`, [userCode]);

  const sql = `
    INSERT INTO password_reset_otps (user_code, opt, expires_at)
    VALUES (?, ?, ?)
  `;
  const [result] = await pool.query(sql, [userCode, opt, expiresAt]);
  return result;
}

 async function getValidOtp(userCode) {
  const sql = `
    SELECT id, user_code, opt, expires_at
    FROM password_reset_otps
    WHERE user_code = ? AND expires_at > NOW()
    ORDER BY id DESC
    LIMIT 1
  `;
  const [rows] = await pool.query(sql, [userCode]);
  return rows?.[0] || null;
}

 async function deleteOtp(userCode) {
  const [result] = await pool.query(
    `DELETE FROM password_reset_otps WHERE user_code = ?`,
    [userCode]
  );
  return result;
}
// đổi mật khẩu theo staffCode
const changePassword = async (staffCode, newHashPassword) => {
  const [result] = await pool.query(
    "UPDATE ACCOUNTS SET Hash_password = ? WHERE Staff_code = ?",
    [newHashPassword, staffCode]
  );
  return result;
};


export {
  postAccount,
  putAccountStatus,
  getAccountByUserName,
  saveRefreshTokenToDB,
  getRefreshTokenByUserName,
  deleteRefreshTokenByUserName,
  changePassword,
  saveOtp, getValidOtp, deleteOtp // xử otp
};
