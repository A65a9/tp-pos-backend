const { Pool } = require('pg');
const bcrypt = require('bcrypt');

const pool = new Pool({
    user: 'postgres',
    host: 'localhost',
    database: 'mytppos_db',
    password: '12345',
    port: 5433,
});

async function setup() {
    const hash = await bcrypt.hash('TPAdmin2025', 10);
    await pool.query('UPDATE users SET password_hash = $1 WHERE username = $2', [hash, 'tp_tech']);
    console.log('✅ Setup complete!');
    console.log('Username: tp_tech');
    console.log('Password: TPAdmin2025');
    process.exit();
}
setup();