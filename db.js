require("dotenv").config({ quiet: true });
const mysql = require("mysql2/promise");

const isProd = process.env.NODE_ENV === "production";

if (isProd) {
  const missing = ["DB_HOST", "DB_USER", "DB_PASSWORD", "DB_NAME"].filter(k => !process.env[k]);
  if (missing.length) {
    console.error(`Missing required environment variables: ${missing.join(", ")}`);
    process.exit(1);
  }
  if (process.env.DB_USER === "root") {
    console.error("Refusing to run in production as the database 'root' user. Create a dedicated user.");
    process.exit(1);
  }
}

const pool = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "",
  database: process.env.DB_NAME || "cyber_awareness_portal",
  charset: "utf8mb4",
  waitForConnections: true,
  connectionLimit: Number(process.env.DB_POOL_SIZE || 10),
  enableKeepAlive: true,
  connectTimeout: 10000,
  // Turn this on for managed databases (PlanetScale, RDS, DigitalOcean, etc.)
  ssl: process.env.DB_SSL === "true" ? { rejectUnauthorized: true } : undefined
});

module.exports = pool;
