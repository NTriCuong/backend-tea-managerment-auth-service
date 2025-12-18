import mysql from 'mysql2/promise';   //  import mysql2 dạng promise
import dotenv from 'dotenv';

dotenv.config();
const pool = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    port: process.env.DB_PORT,
    connectionLimit: 10, // Số kết nối tối đa trong pool 
    queueLimit: 0,                     // Giới hạn hàng chờ (0 = không giới hạn)
    charset: 'utf8mb4_general_ci',      // Bộ mã ký tự (hỗ trợ tiếng Việt, emoji)
    timezone: '+07:00',                  // Múi giờ (UTC+7 cho Việt Nam)
    dateStrings: true                   // Trả về giá trị ngày tháng dưới dạng chuỗi Data object
});
// (11) Khóa bí mật để ký / verify JWT
const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-key';

// (12) Thời gian sống của access token (ví dụ: 1h, 15m, 7d)
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';

export default pool;
export { JWT_SECRET, JWT_EXPIRES_IN };