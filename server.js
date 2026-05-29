const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));

// Client POS Database
const pool = new Pool({
    user: 'postgres',
    host: 'localhost',
    database: 'mytppos_db',
    password: '12345',
    port: 5433,
});

// Master Database connection (for license verification)
const masterPool = new Pool({
    user: 'postgres',
    host: 'localhost',
    database: 'tp_master_db',
    password: '12345',
    port: 5433,
});

// ==================== MIDDLEWARE ====================
const authenticateToken = (req, res, next) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) {
        return res.status(401).json({ error: 'No token provided' });
    }
    try {
        const decoded = jwt.verify(token, 'my_secret');
        req.user = decoded;
        next();
    } catch (error) {
        res.status(401).json({ error: 'Invalid token' });
    }
};

// ==================== HEALTH CHECK ====================
app.get('/api/health', (req, res) => {
    res.json({ status: 'success', message: 'MyTPPOS Running' });
});

// ==================== LOGIN ====================
app.post('/api/login', async (req, res) => {
    const { username, password, license_key } = req.body;
    
    if (!license_key) {
        return res.status(401).json({ error: 'License key required' });
    }
    
    try {
        const masterResult = await masterPool.query(
            `SELECT id, business_name, subscription_status, subscription_expiry 
             FROM clients 
             WHERE license_key = $1`,
            [license_key]
        );
        
        if (masterResult.rows.length === 0) {
            return res.status(401).json({ error: 'Invalid license key' });
        }
        
        const client = masterResult.rows[0];
        const clientId = client.id;
        const businessName = client.business_name;
        
        if (client.subscription_status !== 'active') {
            return res.status(401).json({ error: 'License suspended. Contact TP Technologies.' });
        }
        
        const expiryDate = new Date(client.subscription_expiry);
        const now = new Date();
        if (expiryDate < now) {
            return res.status(401).json({ error: 'License expired. Please renew.' });
        }
        
        const userResult = await pool.query(
            `SELECT u.*, r.name as role_name 
             FROM users u 
             JOIN roles r ON u.role_id = r.id 
             WHERE u.username = $1 AND u.client_id = $2`,
            [username, clientId]
        );
        
        if (userResult.rows.length === 0) {
            return res.status(401).json({ error: 'Invalid username for this business' });
        }
        
        const user = userResult.rows[0];
        
        if (password !== user.password_hash) {
            return res.status(401).json({ error: 'Invalid password' });
        }
        
        const token = jwt.sign(
            { 
                id: user.id, 
                username: user.username, 
                role: user.role_name,
                client_id: clientId,
                business_name: businessName
            }, 
            'my_secret', 
            { expiresIn: '7d' }
        );
        
        res.json({ 
            success: true, 
            token, 
            user: { 
                id: user.id, 
                username: user.username, 
                full_name: user.full_name, 
                role: user.role_name,
                business_name: businessName
            } 
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// ==================== CHECK SUSPENSION STATUS ====================
app.get('/api/check-suspension', authenticateToken, async (req, res) => {
    const clientId = req.user.client_id;
    
    try {
        const result = await masterPool.query(
            `SELECT subscription_status, suspension_reason, suspended_at 
             FROM clients 
             WHERE id = $1`,
            [clientId]
        );
        
        if (result.rows.length === 0) {
            return res.json({ suspended: false });
        }
        
        const client = result.rows[0];
        
        res.json({
            suspended: client.subscription_status === 'suspended',
            reason: client.suspension_reason || 'Your account has been suspended. Please contact TP Technologies.',
            suspended_at: client.suspended_at
        });
    } catch (error) {
        console.error('Error checking suspension:', error);
        res.json({ suspended: false });
    }
});

// ==================== FORGOT PASSWORD (UPDATED - SAVES TO MASTER DB) ====================
app.post('/api/forgot-password', async (req, res) => {
    const { email, license_key } = req.body;
    
    if (!email && !license_key) {
        return res.status(400).json({ error: 'Email or license key required' });
    }
    
    try {
        let clientId = null;
        let userId = null;
        let businessName = null;
        let userEmail = null;
        let userFullName = null;
        
        // Find client by license key in master DB
        if (license_key) {
            const masterResult = await masterPool.query(
                'SELECT id, business_name FROM clients WHERE license_key = $1',
                [license_key]
            );
            if (masterResult.rows.length > 0) {
                clientId = masterResult.rows[0].id;
                businessName = masterResult.rows[0].business_name;
                
                // Find the admin user for this client
                const userResult = await pool.query(
                    'SELECT id, email, full_name FROM users WHERE client_id = $1 AND role_id = 1 LIMIT 1',
                    [clientId]
                );
                if (userResult.rows.length > 0) {
                    userId = userResult.rows[0].id;
                    userEmail = userResult.rows[0].email;
                    userFullName = userResult.rows[0].full_name;
                }
            }
        }
        
        // If not found by license, try by email
        if (!userId && email) {
            const userResult = await pool.query(
                'SELECT id, client_id, email, full_name FROM users WHERE email = $1',
                [email]
            );
            if (userResult.rows.length > 0) {
                userId = userResult.rows[0].id;
                clientId = userResult.rows[0].client_id;
                userEmail = userResult.rows[0].email;
                userFullName = userResult.rows[0].full_name;
                const masterResult = await masterPool.query(
                    'SELECT business_name FROM clients WHERE id = $1',
                    [clientId]
                );
                if (masterResult.rows.length > 0) {
                    businessName = masterResult.rows[0].business_name;
                }
            }
        }
        
        if (!userId) {
            return res.json({ 
                success: true, 
                message: 'If your email or license key is registered, TP Technologies will contact you shortly.' 
            });
        }
        
        // Create reset token
        const resetToken = crypto.randomBytes(32).toString('hex');
        const expiresAt = new Date();
        expiresAt.setHours(expiresAt.getHours() + 24);
        
        // Delete old unused requests for this client in MASTER database
        await masterPool.query(
            'DELETE FROM password_resets WHERE client_id = $1 AND used = false',
            [clientId]
        );
        
        // Insert new reset request into MASTER database (NOT local)
        const insertResult = await masterPool.query(
            `INSERT INTO password_resets (client_id, user_id, token, expires_at, created_at) 
             VALUES ($1, $2, $3, $4, NOW()) RETURNING id`,
            [clientId, userId, resetToken, expiresAt]
        );
        
        console.log(`✅ Password reset request #${insertResult.rows[0].id} created for client: ${businessName} (ID: ${clientId})`);
        
        res.json({ 
            success: true, 
            message: `Password reset request submitted. TP Technologies will contact you shortly.`,
            request_id: insertResult.rows[0].id
        });
        
    } catch (error) {
        console.error('Forgot password error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// ==================== CHANGE PASSWORD ====================
app.post('/api/change-password', authenticateToken, async (req, res) => {
    const { current_password, new_password } = req.body;
    
    if (!current_password || !new_password) {
        return res.status(400).json({ error: 'Current password and new password required' });
    }
    
    if (new_password.length < 4) {
        return res.status(400).json({ error: 'Password must be at least 4 characters' });
    }
    
    try {
        const userId = req.user.id;
        const clientId = req.user.client_id;
        
        const result = await pool.query(
            'SELECT password_hash FROM users WHERE id = $1 AND client_id = $2',
            [userId, clientId]
        );
        
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'User not found' });
        }
        
        const user = result.rows[0];
        
        if (current_password !== user.password_hash) {
            return res.status(401).json({ error: 'Current password is incorrect' });
        }
        
        await pool.query(
            'UPDATE users SET password_hash = $1 WHERE id = $2',
            [new_password, userId]
        );
        
        res.json({ success: true, message: 'Password changed successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== COMPANY SETTINGS ====================
app.get('/api/company/settings', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        
        const result = await pool.query(
            'SELECT * FROM company_settings WHERE client_id = $1',
            [clientId]
        );
        
        if (result.rows.length === 0) {
            const insertResult = await pool.query(
                `INSERT INTO company_settings (client_id, company_name, company_address, company_phone, company_email, tax_number, receipt_footer) 
                 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
                [clientId, req.user.business_name || 'My Store', 'Maseru, Lesotho', '+266 5888 1234', '', '12345678', 'Thank you for shopping with us!']
            );
            return res.json(insertResult.rows[0]);
        }
        
        res.json(result.rows[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put('/api/company/settings', authenticateToken, async (req, res) => {
    const { company_name, company_address, company_phone, company_email, tax_number, receipt_footer } = req.body;
    
    try {
        const clientId = req.user.client_id;
        
        await pool.query(
            `UPDATE company_settings 
             SET company_name = $1, company_address = $2, company_phone = $3, company_email = $4, 
                 tax_number = $5, receipt_footer = $6, updated_at = CURRENT_TIMESTAMP
             WHERE client_id = $7`,
            [company_name, company_address, company_phone, company_email, tax_number, receipt_footer, clientId]
        );
        
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/company/logo', authenticateToken, async (req, res) => {
    const { logo_base64 } = req.body;
    
    try {
        const clientId = req.user.client_id;
        
        await pool.query(
            'UPDATE company_settings SET company_logo = $1 WHERE client_id = $2',
            [logo_base64, clientId]
        );
        
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== PRODUCTS ====================
app.get('/api/products', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        const result = await pool.query(
            'SELECT * FROM products WHERE client_id = $1 ORDER BY name', 
            [clientId]
        );
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/products', authenticateToken, async (req, res) => {
    const { name, price, cost_price, stock_quantity, barcode, category, tax_rate, tax_type, expiry_date, min_stock_level, vat_type, vat_rate } = req.body;
    
    if (!name || !price) {
        return res.status(400).json({ error: 'Name and price required' });
    }
    
    try {
        const clientId = req.user.client_id;
        const finalCostPrice = cost_price || (price * 0.65);
        const finalMinStock = min_stock_level || 5;
        const finalVatType = vat_type || 'inclusive';
        const finalVatRate = vat_rate || (finalVatType === 'zero_rated' ? 0 : 15);
        
        const result = await pool.query(
            `INSERT INTO products (name, price, cost_price, stock_quantity, client_id, barcode, category, tax_rate, tax_type, expiry_date, min_stock_level, vat_type, vat_rate) 
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING *`,
            [name, price, finalCostPrice, stock_quantity || 0, clientId, barcode || null, category || 'General', tax_rate || 15, tax_type || 'inclusive', expiry_date || null, finalMinStock, finalVatType, finalVatRate]
        );
        
        res.json({ success: true, product: result.rows[0] });
    } catch (error) {
        console.error('Error creating product:', error);
        res.status(500).json({ error: error.message });
    }
});

app.put('/api/products/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { name, price, cost_price, stock_quantity, barcode, category, tax_rate, tax_type, expiry_date, min_stock_level, vat_type, vat_rate } = req.body;
    
    try {
        const clientId = req.user.client_id;
        
        await pool.query(
            `UPDATE products SET name=$1, price=$2, cost_price=$3, stock_quantity=$4, barcode=$5, category=$6, tax_rate=$7, tax_type=$8, expiry_date=$9, min_stock_level=$10, vat_type=$11, vat_rate=$12
             WHERE id=$13 AND client_id=$14`,
            [name, price, cost_price, stock_quantity, barcode, category, tax_rate || 15, tax_type || 'inclusive', expiry_date, min_stock_level || 5, vat_type || 'inclusive', vat_rate || 15, id, clientId]
        );
        
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete('/api/products/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    
    try {
        const clientId = req.user.client_id;
        
        await pool.query('DELETE FROM sale_items WHERE product_id = $1', [id]);
        await pool.query('DELETE FROM products WHERE id = $1 AND client_id = $2', [id, clientId]);
        
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== DASHBOARD STATS ====================
app.get('/api/stats', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        
        const todaySales = await pool.query(
            `SELECT COALESCE(SUM(total_amount), 0) as total 
             FROM sales 
             WHERE client_id = $1 AND DATE(sale_date) = CURRENT_DATE AND is_returned = false`,
            [clientId]
        );
        
        const productCount = await pool.query(
            'SELECT COUNT(*) as count FROM products WHERE client_id = $1',
            [clientId]
        );
        
        const lowStock = await pool.query(
            'SELECT COUNT(*) as count FROM products WHERE client_id = $1 AND stock_quantity < min_stock_level',
            [clientId]
        );
        
        res.json({
            today_sales: parseFloat(todaySales.rows[0].total),
            total_products: parseInt(productCount.rows[0].count),
            low_stock_count: parseInt(lowStock.rows[0].count)
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== SALES ====================
app.post('/api/sales', authenticateToken, async (req, res) => {
    const { items, total, subtotal, tax_amount, payment, sale_type, customer_id, discount_type, discount_value, discount_amount } = req.body;
    
    try {
        const clientId = req.user.client_id;
        const userId = req.user.id;
        
        const saleNumber = 'INV-' + Date.now();
        
        let totalProfit = 0;
        for (const item of items) {
            const productResult = await pool.query(
                'SELECT cost_price, price FROM products WHERE id = $1 AND client_id = $2',
                [item.id, clientId]
            );
            const costPrice = productResult.rows[0]?.cost_price || (item.price * 0.65);
            totalProfit += (item.price - costPrice) * item.quantity;
        }
        
        const finalDiscountAmount = discount_amount || 0;
        const finalTotal = total - finalDiscountAmount;
        
        const saleResult = await pool.query(
            `INSERT INTO sales (sale_number, user_id, total_amount, subtotal, tax_amount, payment_method, client_id, 
                               sale_type, customer_id, profit, paid_amount, balance_due, discount_amount, discount_type, discount_value) 
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id`,
            [saleNumber, userId, finalTotal, subtotal || total, tax_amount || 0, payment, clientId, 
             sale_type || 'cash', customer_id || null, totalProfit, finalTotal, 0, finalDiscountAmount, discount_type || null, discount_value || 0]
        );
        
        const saleId = saleResult.rows[0].id;
        
        for (const item of items) {
            await pool.query(
                `INSERT INTO sale_items (sale_id, product_id, quantity, price) 
                 VALUES ($1, $2, $3, $4)`,
                [saleId, item.id, item.quantity, item.price]
            );
            
            await pool.query(
                `UPDATE products SET stock_quantity = stock_quantity - $1 
                 WHERE id = $2 AND client_id = $3`,
                [item.quantity, item.id, clientId]
            );
        }
        
        res.json({ 
            success: true, 
            sale_number: saleNumber, 
            total: finalTotal, 
            profit: totalProfit
        });
    } catch (error) {
        console.error('Sale error:', error);
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/sales', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        
        const result = await pool.query(
            `SELECT s.*, c.name as customer_name 
             FROM sales s
             LEFT JOIN customers c ON s.customer_id = c.id
             WHERE s.client_id = $1 
             ORDER BY s.sale_date DESC LIMIT 50`,
            [clientId]
        );
        
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== PROMOTIONS ====================
app.get('/api/promotions', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        const result = await pool.query(
            `SELECT p.*, 
                (SELECT COUNT(*) FROM promotion_products WHERE promotion_id = p.id) as product_count
             FROM promotions p
             WHERE p.client_id = $1
             ORDER BY p.id DESC`,
            [clientId]
        );
        console.log('Promotions fetched for client', clientId, ':', result.rows.length);
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching promotions:', error);
        res.json([]);
    }
});

app.post('/api/promotions', authenticateToken, async (req, res) => {
    const { name, discount_type, discount_value, start_date, end_date, product_ids } = req.body;
    const clientId = req.user.client_id;
    
    console.log('Creating promotion for client:', clientId);
    console.log('Product IDs:', product_ids);
    
    try {
        const result = await pool.query(
            `INSERT INTO promotions (client_id, name, discount_type, discount_value, start_date, end_date, is_active)
             VALUES ($1, $2, $3, $4, $5, $6, true) RETURNING *`,
            [clientId, name, discount_type, discount_value, start_date, end_date]
        );
        
        const promotionId = result.rows[0].id;
        
        if (product_ids && product_ids.length > 0) {
            for (const productId of product_ids) {
                await pool.query(
                    `INSERT INTO promotion_products (promotion_id, product_id) VALUES ($1, $2)`,
                    [promotionId, productId]
                );
                console.log(`Linked product ${productId} to promotion ${promotionId}`);
            }
        }
        
        res.json({ success: true, promotion: result.rows[0] });
    } catch (error) {
        console.error('Error creating promotion:', error);
        res.status(500).json({ error: error.message });
    }
});

app.delete('/api/promotions/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const clientId = req.user.client_id;
    
    try {
        await pool.query('DELETE FROM promotion_products WHERE promotion_id = $1', [id]);
        await pool.query('DELETE FROM promotions WHERE id = $1 AND client_id = $2', [id, clientId]);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== APPLY PROMOTIONS TO CART ====================
app.post('/api/apply-promotions', authenticateToken, async (req, res) => {
    const { items } = req.body;
    const clientId = req.user.client_id;
    const currentDate = new Date().toISOString().split('T')[0];
    
    console.log('=== APPLYING PROMOTIONS ===');
    console.log('Client ID:', clientId);
    console.log('Items:', JSON.stringify(items, null, 2));
    
    try {
        const promotionsResult = await pool.query(
            `SELECT p.*, pp.product_id 
             FROM promotions p
             JOIN promotion_products pp ON p.id = pp.promotion_id
             WHERE p.client_id = $1 
               AND p.is_active = true 
               AND p.start_date <= $2 
               AND p.end_date >= $2`,
            [clientId, currentDate]
        );
        
        console.log('Active promotions found:', promotionsResult.rows.length);
        
        const productPromotions = {};
        for (const promo of promotionsResult.rows) {
            if (promo.product_id) {
                productPromotions[promo.product_id] = promo;
                console.log(`Product ${promo.product_id} has promotion: ${promo.name} - ${promo.discount_value}${promo.discount_type === 'percentage' ? '%' : 'M'}`);
            }
        }
        
        const processedItems = items.map(item => {
            const promotion = productPromotions[item.id];
            let discountedPrice = item.price;
            let discountApplied = 0;
            let promotionName = null;
            
            if (promotion) {
                promotionName = promotion.name;
                if (promotion.discount_type === 'percentage') {
                    discountApplied = (item.price * promotion.discount_value) / 100;
                    discountedPrice = item.price - discountApplied;
                    console.log(`Applied ${promotion.discount_value}% discount: M${item.price} -> M${discountedPrice}`);
                } else if (promotion.discount_type === 'fixed') {
                    discountApplied = promotion.discount_value;
                    discountedPrice = item.price - discountApplied;
                    if (discountedPrice < 0) discountedPrice = 0;
                    console.log(`Applied M${promotion.discount_value} discount: M${item.price} -> M${discountedPrice}`);
                }
            }
            
            return {
                ...item,
                original_price: item.price,
                discounted_price: discountedPrice,
                discount_applied: discountApplied,
                promotion_name: promotionName,
                total: discountedPrice * item.quantity
            };
        });
        
        console.log('Processed items:', JSON.stringify(processedItems, null, 2));
        console.log('=== END APPLY PROMOTIONS ===');
        
        res.json({ 
            success: true, 
            items: processedItems,
            has_promotions: processedItems.some(i => i.discount_applied > 0)
        });
    } catch (error) {
        console.error('Apply promotions error:', error);
        res.status(500).json({ error: error.message });
    }
});

// ==================== PURCHASES ====================
app.get('/api/purchases', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        const result = await pool.query(
            `SELECT p.*, s.name as supplier_name,
                (SELECT COUNT(*) FROM purchase_items WHERE purchase_id = p.id) as item_count
             FROM purchases p
             LEFT JOIN suppliers s ON p.supplier_id = s.id
             WHERE p.client_id = $1
             ORDER BY p.created_at DESC`,
            [clientId]
        );
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/purchases', authenticateToken, async (req, res) => {
    const { supplier_id, items, notes, purchase_date } = req.body;
    const clientId = req.user.client_id;
    const userId = req.user.id;
    
    try {
        const purchaseNumber = 'PO-' + Date.now();
        let totalAmount = 0;
        
        const purchaseResult = await pool.query(
            `INSERT INTO purchases (client_id, supplier_id, purchase_number, total_amount, notes, created_by, purchase_date)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
            [clientId, supplier_id || null, purchaseNumber, 0, notes || null, userId, purchase_date || new Date()]
        );
        const purchaseId = purchaseResult.rows[0].id;
        
        for (const item of items) {
            const itemTotal = item.cost_price * item.quantity;
            totalAmount += itemTotal;
            
            await pool.query(
                `INSERT INTO purchase_items (purchase_id, product_id, quantity, cost_price, total)
                 VALUES ($1, $2, $3, $4, $5)`,
                [purchaseId, item.product_id, item.quantity, item.cost_price, itemTotal]
            );
            
            await pool.query(
                `UPDATE products SET stock_quantity = stock_quantity + $1, cost_price = $2
                 WHERE id = $3 AND client_id = $4`,
                [item.quantity, item.cost_price, item.product_id, clientId]
            );
        }
        
        await pool.query('UPDATE purchases SET total_amount = $1 WHERE id = $2', [totalAmount, purchaseId]);
        
        res.json({ success: true, purchase_number: purchaseNumber, purchase_id: purchaseId });
    } catch (error) {
        console.error('Purchase error:', error);
        res.status(500).json({ error: error.message });
    }
});

// ==================== PRICE TAGS / LABELS ====================
app.post('/api/generate-labels', authenticateToken, async (req, res) => {
    const { product_ids, label_size } = req.body;
    const clientId = req.user.client_id;
    const CURRENCY = { symbol: 'M' };
    
    try {
        let products;
        if (product_ids && product_ids.length > 0) {
            const result = await pool.query(
                `SELECT * FROM products WHERE id = ANY($1::int[]) AND client_id = $2`,
                [product_ids, clientId]
            );
            products = result.rows;
        } else {
            const result = await pool.query(
                `SELECT * FROM products WHERE client_id = $1 AND stock_quantity > 0 ORDER BY name`,
                [clientId]
            );
            products = result.rows;
        }
        
        const labelSizeClass = label_size === 'small' ? 'label-small' : label_size === 'large' ? 'label-large' : 'label-medium';
        
        let labelsHtml = `<!DOCTYPE html>
        <html>
        <head>
            <title>Price Tags / Barcode Labels</title>
            <style>
                @page { size: A4; margin: 10mm; }
                body { font-family: Arial, sans-serif; margin: 0; padding: 0; }
                .labels-container { display: flex; flex-wrap: wrap; gap: 10px; }
                .label-small { width: 80px; padding: 5px; font-size: 10px; text-align: center; border: 1px solid #ddd; border-radius: 5px; }
                .label-medium { width: 120px; padding: 10px; font-size: 12px; text-align: center; border: 1px solid #ddd; border-radius: 5px; }
                .label-large { width: 160px; padding: 15px; font-size: 14px; text-align: center; border: 1px solid #ddd; border-radius: 5px; }
                .product-name { font-weight: bold; margin-bottom: 5px; }
                .product-price { color: #28a745; font-weight: bold; margin: 5px 0; }
                .barcode { font-family: 'Courier New', monospace; font-size: 12px; margin: 5px 0; }
                @media print { .no-print { display: none; } .labels-container { gap: 10px; } }
            </style>
        </head>
        <body>
            <div class="no-print" style="text-align: center; margin-bottom: 20px;">
                <h2>Price Tags / Barcode Labels</h2>
                <button onclick="window.print()">Print Labels</button>
                <button onclick="window.close()">Close</button>
            </div>
            <div class="labels-container">`;
        
        for (const product of products) {
            const barcode = product.barcode || `TP-${product.id}`;
            labelsHtml += `
                <div class="${labelSizeClass}">
                    <div class="product-name">${product.name}</div>
                    <div class="product-price">${CURRENCY.symbol}${Number(product.price).toFixed(2)}</div>
                    <div class="barcode">${barcode}</div>
                    <div style="font-size: 10px; margin-top: 5px;">${req.user.business_name || 'My Store'}</div>
                </div>`;
        }
        
        labelsHtml += `
            </div>
            <div class="no-print" style="text-align: center; margin-top: 20px;">
                <button onclick="window.print()">Print Labels</button>
                <button onclick="window.close()">Close</button>
            </div>
        </body>
        </html>`;
        
        res.json({ success: true, html: labelsHtml });
    } catch (error) {
        console.error('Error generating labels:', error);
        res.status(500).json({ error: error.message });
    }
});

// ==================== REPORTS (EXISTING) ====================
app.get('/api/reports/daily', authenticateToken, async (req, res) => {
    const { date } = req.query;
    const targetDate = date || new Date().toISOString().slice(0, 10);
    
    try {
        const clientId = req.user.client_id;
        
        const result = await pool.query(
            `SELECT 
                COALESCE(SUM(total_amount), 0) as total_sales,
                COUNT(*) as total_transactions,
                COALESCE(AVG(total_amount), 0) as average_transaction,
                COALESCE(SUM(CASE WHEN payment_method = 'cash' THEN total_amount ELSE 0 END), 0) as cash_sales,
                COALESCE(SUM(CASE WHEN payment_method = 'mpesa' THEN total_amount ELSE 0 END), 0) as mpesa_sales,
                COALESCE(SUM(CASE WHEN payment_method = 'card' THEN total_amount ELSE 0 END), 0) as card_sales
             FROM sales 
             WHERE client_id = $1 AND DATE(sale_date) = $2 AND is_returned = false`,
            [clientId, targetDate]
        );
        
        res.json({ summary: result.rows[0] });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/reports/weekly', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        
        const result = await pool.query(
            `SELECT 
                DATE(sale_date) as date,
                COALESCE(SUM(total_amount), 0) as total_sales
             FROM sales 
             WHERE client_id = $1 AND sale_date >= CURRENT_DATE - INTERVAL '7 days' AND is_returned = false
             GROUP BY DATE(sale_date)
             ORDER BY date ASC`,
            [clientId]
        );
        
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/reports/top-products', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        
        const result = await pool.query(
            `SELECT 
                p.name,
                SUM(si.quantity) as total_quantity,
                SUM(si.quantity * si.price) as total_amount
             FROM sale_items si
             JOIN sales s ON si.sale_id = s.id
             JOIN products p ON si.product_id = p.id
             WHERE s.client_id = $1 AND s.is_returned = false
             GROUP BY p.id, p.name
             ORDER BY total_quantity DESC
             LIMIT 10`,
            [clientId]
        );
        
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/reports/low-stock', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        
        const result = await pool.query(
            `SELECT 
                id, name, stock_quantity, COALESCE(min_stock_level, 5) as min_stock_level
             FROM products 
             WHERE client_id = $1 AND stock_quantity <= COALESCE(min_stock_level, 5)
             ORDER BY stock_quantity ASC`,
            [clientId]
        );
        
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/reports/profit', authenticateToken, async (req, res) => {
    const { start_date, end_date } = req.query;
    const clientId = req.user.client_id;
    
    try {
        const result = await pool.query(
            `SELECT 
                COALESCE(SUM(total_amount), 0) as total_revenue,
                COALESCE(SUM(profit), 0) as total_profit,
                COALESCE(SUM(total_amount) - SUM(profit), 0) as total_cost,
                COUNT(*) as total_transactions             FROM sales 
             WHERE client_id = $1 
             AND DATE(sale_date) BETWEEN $2 AND $3
             AND is_returned = false`,
            [clientId, start_date, end_date]
        );
        res.json(result.rows[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== NEW ENHANCED REPORTS ENDPOINTS ====================

// RECENT TRANSACTIONS FOR REPORTS
app.get('/api/reports/recent-transactions', authenticateToken, async (req, res) => {
    const { limit = 50 } = req.query;
    const clientId = req.user.client_id;
    
    try {
        const result = await pool.query(
            `SELECT 
                s.id,
                s.sale_number as invoice_no,
                s.sale_date as date,
                s.created_at,
                s.total_amount as total,
                s.subtotal,
                s.tax_amount as vat_amount,
                s.payment_method,
                s.sale_type,
                u.full_name as cashier,
                (SELECT COUNT(*) FROM sale_items WHERE sale_id = s.id) as item_count
             FROM sales s
             LEFT JOIN users u ON s.user_id = u.id
             WHERE s.client_id = $1 AND s.is_returned = false
             ORDER BY s.sale_date DESC
             LIMIT $2`,
            [clientId, parseInt(limit)]
        );
        
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching recent transactions:', error);
        res.status(500).json({ error: error.message });
    }
});

// CUSTOM DATE RANGE REPORT
app.get('/api/reports/custom', authenticateToken, async (req, res) => {
    const { start_date, end_date } = req.query;
    const clientId = req.user.client_id;
    
    if (!start_date || !end_date) {
        return res.status(400).json({ error: 'Start date and end date required' });
    }
    
    try {
        const summaryResult = await pool.query(
            `SELECT 
                COALESCE(SUM(total_amount), 0) as total_revenue,
                COALESCE(SUM(profit), 0) as total_profit,
                COALESCE(SUM(total_amount) - SUM(profit), 0) as total_cost,
                COUNT(*) as total_transactions,
                COALESCE(AVG(total_amount), 0) as average_transaction,
                COALESCE(SUM(CASE WHEN payment_method = 'cash' THEN total_amount ELSE 0 END), 0) as cash_sales,
                COALESCE(SUM(CASE WHEN payment_method = 'mpesa' THEN total_amount ELSE 0 END), 0) as mpesa_sales,
                COALESCE(SUM(CASE WHEN payment_method = 'card' THEN total_amount ELSE 0 END), 0) as card_sales,
                CASE 
                    WHEN COALESCE(SUM(total_amount), 0) > 0 
                    THEN (COALESCE(SUM(profit), 0) / COALESCE(SUM(total_amount), 0)) * 100 
                    ELSE 0 
                END as profit_margin
             FROM sales 
             WHERE client_id = $1 
               AND DATE(sale_date) BETWEEN $2 AND $3 
               AND is_returned = false`,
            [clientId, start_date, end_date]
        );
        
        const dailyResult = await pool.query(
            `SELECT 
                DATE(sale_date) as date,
                COALESCE(SUM(total_amount), 0) as amount,
                COUNT(*) as transactions
             FROM sales 
             WHERE client_id = $1 
               AND DATE(sale_date) BETWEEN $2 AND $3 
               AND is_returned = false
             GROUP BY DATE(sale_date)
             ORDER BY date ASC`,
            [clientId, start_date, end_date]
        );
        
        const topProductsResult = await pool.query(
            `SELECT 
                p.id,
                p.name,
                COALESCE(SUM(si.quantity), 0) as total_quantity,
                COALESCE(SUM(si.quantity * si.price), 0) as total_amount,
                COALESCE(SUM(si.quantity * (si.price - COALESCE(p.cost_price, si.price * 0.65))), 0) as total_profit
             FROM sale_items si
             JOIN sales s ON si.sale_id = s.id
             JOIN products p ON si.product_id = p.id
             WHERE s.client_id = $1 
               AND DATE(s.sale_date) BETWEEN $2 AND $3 
               AND s.is_returned = false
             GROUP BY p.id, p.name
             ORDER BY total_amount DESC
             LIMIT 20`,
            [clientId, start_date, end_date]
        );
        
        const transactionsResult = await pool.query(
            `SELECT 
                s.id,
                s.sale_number as invoice_no,
                s.sale_date as date,
                s.created_at,
                s.total_amount as total,
                s.subtotal,
                s.tax_amount as vat_amount,
                s.payment_method,
                u.full_name as cashier,
                (SELECT COUNT(*) FROM sale_items WHERE sale_id = s.id) as item_count
             FROM sales s
             LEFT JOIN users u ON s.user_id = u.id
             WHERE s.client_id = $1 
               AND DATE(s.sale_date) BETWEEN $2 AND $3 
               AND s.is_returned = false
             ORDER BY s.sale_date DESC
             LIMIT 100`,
            [clientId, start_date, end_date]
        );
        
        res.json({
            ...summaryResult.rows[0],
            daily_sales: dailyResult.rows,
            top_products: topProductsResult.rows,
            transactions: transactionsResult.rows
        });
    } catch (error) {
        console.error('Error fetching custom report:', error);
        res.status(500).json({ error: error.message });
    }
});

// MONTHLY REPORT
app.get('/api/reports/monthly', authenticateToken, async (req, res) => {
    const { year, month } = req.query;
    const clientId = req.user.client_id;
    const targetYear = year || new Date().getFullYear();
    const targetMonth = month || (new Date().getMonth() + 1);
    
    try {
        const result = await pool.query(
            `SELECT 
                DATE(sale_date) as date, 
                COUNT(*) as transactions, 
                SUM(total_amount) as total_sales, 
                SUM(profit) as total_profit
             FROM sales 
             WHERE client_id = $1 
               AND EXTRACT(YEAR FROM sale_date) = $2 
               AND EXTRACT(MONTH FROM sale_date) = $3 
               AND is_returned = false
             GROUP BY DATE(sale_date) 
             ORDER BY date`,
            [clientId, targetYear, targetMonth]
        );
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching monthly report:', error);
        res.status(500).json({ error: error.message });
    }
});

// ENHANCED DAILY REPORT WITH HOURLY BREAKDOWN
app.get('/api/reports/daily-enhanced', authenticateToken, async (req, res) => {
    const { date } = req.query;
    const targetDate = date || new Date().toISOString().slice(0, 10);
    const clientId = req.user.client_id;
    
    try {
        const summaryResult = await pool.query(
            `SELECT 
                COALESCE(SUM(total_amount), 0) as total_sales,
                COUNT(*) as total_transactions,
                COALESCE(AVG(total_amount), 0) as average_transaction,
                COALESCE(SUM(CASE WHEN payment_method = 'cash' THEN total_amount ELSE 0 END), 0) as cash_sales,
                COALESCE(SUM(CASE WHEN payment_method = 'mpesa' THEN total_amount ELSE 0 END), 0) as mpesa_sales,
                COALESCE(SUM(CASE WHEN payment_method = 'card' THEN total_amount ELSE 0 END), 0) as card_sales,
                COALESCE(SUM(CASE WHEN payment_method = 'ecocash' THEN total_amount ELSE 0 END), 0) as ecocash_sales,
                COALESCE(SUM(profit), 0) as total_profit
             FROM sales 
             WHERE client_id = $1 AND DATE(sale_date) = $2 AND is_returned = false`,
            [clientId, targetDate]
        );
        
        const hourlyResult = await pool.query(
            `SELECT 
                EXTRACT(HOUR FROM sale_date) as hour,
                COUNT(*) as transactions,
                COALESCE(SUM(total_amount), 0) as amount
             FROM sales 
             WHERE client_id = $1 AND DATE(sale_date) = $2 AND is_returned = false
             GROUP BY EXTRACT(HOUR FROM sale_date)
             ORDER BY hour ASC`,
            [clientId, targetDate]
        );
        
        res.json({
            summary: summaryResult.rows[0],
            hourly: hourlyResult.rows
        });
    } catch (error) {
        console.error('Error fetching enhanced daily report:', error);
        res.status(500).json({ error: error.message });
    }
});

// ENHANCED PROFIT REPORT WITH MARGIN AND CATEGORIES
app.get('/api/reports/profit-enhanced', authenticateToken, async (req, res) => {
    const { start_date, end_date } = req.query;
    const clientId = req.user.client_id;
    
    try {
        const result = await pool.query(
            `SELECT 
                COALESCE(SUM(total_amount), 0) as total_revenue,
                COALESCE(SUM(profit), 0) as total_profit,
                COALESCE(SUM(total_amount) - SUM(profit), 0) as total_cost,
                COUNT(*) as total_transactions,
                COALESCE(AVG(total_amount), 0) as average_transaction,
                CASE 
                    WHEN COALESCE(SUM(total_amount), 0) > 0 
                    THEN (COALESCE(SUM(profit), 0) / COALESCE(SUM(total_amount), 0)) * 100 
                    ELSE 0 
                END as profit_margin,
                COALESCE(SUM(CASE WHEN payment_method = 'cash' THEN total_amount ELSE 0 END), 0) as cash_sales,
                COALESCE(SUM(CASE WHEN payment_method = 'mpesa' THEN total_amount ELSE 0 END), 0) as mpesa_sales,
                COALESCE(SUM(CASE WHEN payment_method = 'card' THEN total_amount ELSE 0 END), 0) as card_sales
             FROM sales 
             WHERE client_id = $1 
               AND DATE(sale_date) BETWEEN $2 AND $3 
               AND is_returned = false`,
            [clientId, start_date, end_date]
        );
        
        const categoryResult = await pool.query(
            `SELECT 
                COALESCE(p.category, 'General') as category,
                COALESCE(SUM(si.quantity), 0) as quantity_sold,
                COALESCE(SUM(si.quantity * si.price), 0) as revenue,
                COALESCE(SUM(si.quantity * (si.price - COALESCE(p.cost_price, si.price * 0.65))), 0) as profit
             FROM sale_items si
             JOIN sales s ON si.sale_id = s.id
             JOIN products p ON si.product_id = p.id
             WHERE s.client_id = $1 
               AND DATE(s.sale_date) BETWEEN $2 AND $3 
               AND s.is_returned = false
             GROUP BY p.category
             ORDER BY revenue DESC`,
            [clientId, start_date, end_date]
        );
        
        res.json({
            ...result.rows[0],
            category_breakdown: categoryResult.rows
        });
    } catch (error) {
        console.error('Error fetching enhanced profit report:', error);
        res.status(500).json({ error: error.message });
    }
});

// TOP CUSTOMERS REPORT
app.get('/api/reports/top-customers', authenticateToken, async (req, res) => {
    const { start_date, end_date, limit = 10 } = req.query;
    const clientId = req.user.client_id;
    
    try {
        const result = await pool.query(
            `SELECT 
                c.id,
                c.name,
                c.phone,
                c.email,
                COUNT(s.id) as transaction_count,
                COALESCE(SUM(s.total_amount), 0) as total_spent,
                COALESCE(AVG(s.total_amount), 0) as average_spent,
                MAX(s.sale_date) as last_purchase
             FROM customers c
             LEFT JOIN sales s ON c.id = s.customer_id AND s.client_id = $1
             WHERE c.client_id = $1
               AND ($2::date IS NULL OR DATE(s.sale_date) >= $2)
               AND ($3::date IS NULL OR DATE(s.sale_date) <= $3)
               AND (s.is_returned = false OR s.is_returned IS NULL)
             GROUP BY c.id, c.name, c.phone, c.email
             HAVING COUNT(s.id) > 0
             ORDER BY total_spent DESC
             LIMIT $4`,
            [clientId, start_date || null, end_date || null, parseInt(limit)]
        );
        
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching top customers:', error);
        res.status(500).json({ error: error.message });
    }
});

// INVENTORY VALUE REPORT
app.get('/api/reports/inventory-value', authenticateToken, async (req, res) => {
    const clientId = req.user.client_id;
    
    try {
        const result = await pool.query(
            `SELECT 
                COUNT(*) as total_products,
                COALESCE(SUM(stock_quantity * price), 0) as inventory_value_at_selling_price,
                COALESCE(SUM(stock_quantity * COALESCE(cost_price, price * 0.65)), 0) as inventory_value_at_cost,
                COALESCE(AVG(price), 0) as average_product_price,
                COUNT(CASE WHEN stock_quantity <= COALESCE(min_stock_level, 5) THEN 1 END) as low_stock_count,
                COUNT(CASE WHEN stock_quantity = 0 THEN 1 END) as out_of_stock_count
             FROM products 
             WHERE client_id = $1`,
            [clientId]
        );
        
        const categoryResult = await pool.query(
            `SELECT 
                COALESCE(category, 'General') as category,
                COUNT(*) as product_count,
                COALESCE(SUM(stock_quantity * price), 0) as inventory_value
             FROM products 
             WHERE client_id = $1
             GROUP BY category
             ORDER BY inventory_value DESC`,
            [clientId]
        );
        
        res.json({
            ...result.rows[0],
            by_category: categoryResult.rows
        });
    } catch (error) {
        console.error('Error fetching inventory value:', error);
        res.status(500).json({ error: error.message });
    }
});

// EXPORT SALES DATA (CSV)
app.get('/api/reports/export', authenticateToken, async (req, res) => {
    const { start_date, end_date, format = 'json' } = req.query;
    const clientId = req.user.client_id;
    
    try {
        const result = await pool.query(
            `SELECT 
                s.sale_number as invoice_number,
                s.sale_date as date,
                s.total_amount as total,
                s.payment_method,
                u.full_name as cashier,
                c.name as customer_name,
                (SELECT COUNT(*) FROM sale_items WHERE sale_id = s.id) as items_count
             FROM sales s
             LEFT JOIN users u ON s.user_id = u.id
             LEFT JOIN customers c ON s.customer_id = c.id
             WHERE s.client_id = $1 
               AND DATE(s.sale_date) BETWEEN $2 AND $3 
               AND s.is_returned = false
             ORDER BY s.sale_date DESC`,
            [clientId, start_date, end_date]
        );
        
        if (format === 'csv') {
            let csv = 'Invoice Number,Date,Total,Payment Method,Cashier,Customer,Items\n';
            result.rows.forEach(row => {
                csv += `"${row.invoice_number}","${row.date}","${row.total}","${row.payment_method}","${row.cashier || ''}","${row.customer_name || ''}",${row.items_count}\n`;
            });
            res.header('Content-Type', 'text/csv');
            res.attachment(`sales_export_${start_date}_to_${end_date}.csv`);
            return res.send(csv);
        }
        
        res.json(result.rows);
    } catch (error) {
        console.error('Error exporting data:', error);
        res.status(500).json({ error: error.message });
    }
});

// DASHBOARD SUMMARY
app.get('/api/dashboard/summary', authenticateToken, async (req, res) => {
    const clientId = req.user.client_id;
    
    try {
        const todayResult = await pool.query(
            `SELECT 
                COALESCE(SUM(total_amount), 0) as today_sales,
                COUNT(*) as today_transactions
             FROM sales 
             WHERE client_id = $1 AND DATE(sale_date) = CURRENT_DATE AND is_returned = false`,
            [clientId]
        );
        
        const weekResult = await pool.query(
            `SELECT 
                COALESCE(SUM(total_amount), 0) as week_sales,
                COUNT(*) as week_transactions
             FROM sales 
             WHERE client_id = $1 AND sale_date >= CURRENT_DATE - INTERVAL '7 days' AND is_returned = false`,
            [clientId]
        );
        
        const monthResult = await pool.query(
            `SELECT 
                COALESCE(SUM(total_amount), 0) as month_sales,
                COUNT(*) as month_transactions
             FROM sales 
             WHERE client_id = $1 AND sale_date >= DATE_TRUNC('month', CURRENT_DATE) AND is_returned = false`,
            [clientId]
        );
        
        const lowStockResult = await pool.query(
            `SELECT COUNT(*) as low_stock_count
             FROM products 
             WHERE client_id = $1 AND stock_quantity <= COALESCE(min_stock_level, 5)`,
            [clientId]
        );
        
        res.json({
            today: {
                sales: parseFloat(todayResult.rows[0].today_sales),
                transactions: parseInt(todayResult.rows[0].today_transactions)
            },
            week: {
                sales: parseFloat(weekResult.rows[0].week_sales),
                transactions: parseInt(weekResult.rows[0].week_transactions)
            },
            month: {
                sales: parseFloat(monthResult.rows[0].month_sales),
                transactions: parseInt(monthResult.rows[0].month_transactions)
            },
            low_stock_count: parseInt(lowStockResult.rows[0].low_stock_count)
        });
    } catch (error) {
        console.error('Error fetching dashboard summary:', error);
        res.status(500).json({ error: error.message });
    }
});

// ==================== USER MANAGEMENT ====================
app.get('/api/users', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        const result = await pool.query(
            `SELECT u.id, u.username, u.full_name, u.email, u.is_active, r.name as role_name, r.id as role_id
             FROM users u
             JOIN roles r ON u.role_id = r.id
             WHERE u.client_id = $1
             ORDER BY u.created_at DESC`,
            [clientId]
        );
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/roles', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query('SELECT id, name FROM roles ORDER BY id');
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/users', authenticateToken, async (req, res) => {
    const { username, password, full_name, email, role_id } = req.body;
    const clientId = req.user.client_id;
    
    if (!username || !password || !full_name) {
        return res.status(400).json({ error: 'Username, password and full name required' });
    }
    
    try {
        const existing = await pool.query(
            'SELECT id FROM users WHERE username = $1 AND client_id = $2',
            [username, clientId]
        );
        if (existing.rows.length > 0) {
            return res.status(400).json({ error: 'Username already exists' });
        }
        
        const result = await pool.query(
            `INSERT INTO users (username, password_hash, full_name, email, role_id, client_id, is_active)
             VALUES ($1, $2, $3, $4, $5, $6, true) RETURNING id, username, full_name, email`,
            [username, password, full_name, email, role_id || 2, clientId]
        );
        res.json({ success: true, user: result.rows[0] });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put('/api/users/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { full_name, email, role_id, is_active, password } = req.body;
    const clientId = req.user.client_id;
    
    try {
        if (password) {
            await pool.query(
                `UPDATE users SET full_name = $1, email = $2, role_id = $3, is_active = $4, password_hash = $5
                 WHERE id = $6 AND client_id = $7`,
                [full_name, email, role_id, is_active, password, id, clientId]
            );
        } else {
            await pool.query(
                `UPDATE users SET full_name = $1, email = $2, role_id = $3, is_active = $4
                 WHERE id = $5 AND client_id = $6`,
                [full_name, email, role_id, is_active, id, clientId]
            );
        }
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete('/api/users/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const clientId = req.user.client_id;
    
    try {
        await pool.query('DELETE FROM users WHERE id = $1 AND client_id = $2', [id, clientId]);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== CUSTOMERS ====================
app.get('/api/customers', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        const result = await pool.query(
            'SELECT * FROM customers WHERE client_id = $1 ORDER BY name',
            [clientId]
        );
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/customers', authenticateToken, async (req, res) => {
    const { name, phone, email, address, tax_number } = req.body;
    const clientId = req.user.client_id;
    
    if (!name) return res.status(400).json({ error: 'Customer name required' });
    
    try {
        const result = await pool.query(
            `INSERT INTO customers (client_id, name, phone, email, address, tax_number)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
            [clientId, name, phone, email, address, tax_number]
        );
        res.json({ success: true, customer: result.rows[0] });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put('/api/customers/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { name, phone, email, address, tax_number } = req.body;
    const clientId = req.user.client_id;
    
    try {
        await pool.query(
            `UPDATE customers SET name=$1, phone=$2, email=$3, address=$4, tax_number=$5
             WHERE id=$6 AND client_id=$7`,
            [name, phone, email, address, tax_number, id, clientId]
        );
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete('/api/customers/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const clientId = req.user.client_id;
    
    try {
        await pool.query('DELETE FROM customers WHERE id = $1 AND client_id = $2', [id, clientId]);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== SUPPLIERS ====================
app.get('/api/suppliers', authenticateToken, async (req, res) => {
    try {
        const clientId = req.user.client_id;
        const result = await pool.query(
            'SELECT * FROM suppliers WHERE client_id = $1 ORDER BY name',
            [clientId]
        );
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/suppliers', authenticateToken, async (req, res) => {
    const { name, contact_person, phone, email, address } = req.body;
    const clientId = req.user.client_id;
    
    if (!name) return res.status(400).json({ error: 'Supplier name required' });
    
    try {
        const result = await pool.query(
            `INSERT INTO suppliers (client_id, name, contact_person, phone, email, address)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
            [clientId, name, contact_person, phone, email, address]
        );
        res.json({ success: true, supplier: result.rows[0] });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put('/api/suppliers/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { name, contact_person, phone, email, address } = req.body;
    const clientId = req.user.client_id;
    
    try {
        await pool.query(
            `UPDATE suppliers SET name=$1, contact_person=$2, phone=$3, email=$4, address=$5
             WHERE id=$6 AND client_id=$7`,
            [name, contact_person, phone, email, address, id, clientId]
        );
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete('/api/suppliers/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const clientId = req.user.client_id;
    
    try {
        await pool.query('DELETE FROM suppliers WHERE id = $1 AND client_id = $2', [id, clientId]);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== STOCK ADJUSTMENTS ====================
app.post('/api/stock-adjustments', authenticateToken, async (req, res) => {
    const { product_id, quantity, type, reason } = req.body;
    const clientId = req.user.client_id;
    const userId = req.user.id;
    
    try {
        await pool.query('BEGIN');
        
        await pool.query(
            'UPDATE products SET stock_quantity = stock_quantity - $1 WHERE id = $2 AND client_id = $3',
            [quantity, product_id, clientId]
        );
        
        await pool.query(
            `INSERT INTO stock_adjustments (client_id, product_id, quantity, type, reason, created_by)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [clientId, product_id, quantity, type, reason, userId]
        );
        
        await pool.query('COMMIT');
        res.json({ success: true });
    } catch (error) {
        await pool.query('ROLLBACK');
        res.status(500).json({ error: error.message });
    }
});

// ==================== UNPAID TRANSACTIONS ====================
app.get('/api/reports/unpaid', authenticateToken, async (req, res) => {
    const clientId = req.user.client_id;
    
    try {
        const result = await pool.query(
            `SELECT s.*, c.name as customer_name 
             FROM sales s 
             LEFT JOIN customers c ON s.customer_id = c.id 
             WHERE s.client_id = $1 AND s.balance_due > 0 AND s.is_returned = false 
             ORDER BY s.sale_date DESC`,
            [clientId]
        );
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== START SERVER ====================
const PORT = 5000;
app.listen(PORT, () => {
    console.log(`\n╔════════════════════════════════════════════════════════════════╗`);
    console.log(`║                    MyTPPOS BACKEND RUNNING                      ║`);
    console.log(`╠════════════════════════════════════════════════════════════════╣`);
    console.log(`║   🚀 Server: http://localhost:${PORT}                              ║`);
    console.log(`║   📊 Health: http://localhost:${PORT}/api/health                   ║`);
    console.log(`║                                                                    ║`);
    console.log(`║   🔐 License: Auto from Master DB                                 ║`);
    console.log(`║   🔔 Suspension Check: Active                                     ║`);
    console.log(`║   🎯 Promotions: Active & Auto-apply                              ║`);
    console.log(`║   💰 VAT: Product-level & Cart toggle                             ║`);
    console.log(`║   👥 Users & Roles: Active                                        ║`);
    console.log(`║   👤 Customers & Suppliers: Active                                ║`);
    console.log(`║   📈 Profit Reports: Auto-calculated                              ║`);
    console.log(`║   📦 Purchases: Active                                            ║`);
    console.log(`║   🏷️ Price Tags/Labels: Active                                    ║`);
    console.log(`║   💰 Auto Cost Price: 65% of selling price                        ║`);
    console.log(`║   🔐 PASSWORD RESET: Saving to MASTER DB                          ║`);
    console.log(`╚════════════════════════════════════════════════════════════════╝\n`);
});