const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient();
const app = express();

const JWT_SECRET = process.env.JWT_SECRET || 'supersecretkey';

app.use(
  cors({
    origin: process.env.FRONTEND_URL || 'http://localhost:3000',
    credentials: true,
  })
);

app.use(express.json());

// Auth Middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: 'Access token required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
};

// 1. Auth: Seed Mock Data & First User
app.post('/api/seed', async (req, res) => {
  try {
    const existingUser = await prisma.user.findFirst();
    if (!existingUser) {
      const hashedPassword = await bcrypt.hash('password123', 10);
      await prisma.user.create({
        data: {
          name: 'Alex Johnson',
          email: 'alex@example.com',
          password: hashedPassword,
        },
      });
    }

    const count = await prisma.metric.count();
    if (count === 0) {
      await prisma.metric.createMany({
        data: [
          { month: 'Jan', revenue: 4000, users: 240, churn: 1.2 },
          { month: 'Feb', revenue: 6500, users: 380, churn: 1.0 },
          { month: 'Mar', revenue: 8000, users: 510, churn: 0.8 },
          { month: 'Apr', revenue: 9500, users: 690, churn: 0.7 },
          { month: 'May', revenue: 12000, users: 850, churn: 0.5 },
          { month: 'Jun', revenue: 15400, users: 1020, churn: 0.4 },
        ],
      });
    }

    res.json({ message: 'Database seeded! User: alex@example.com / password123' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Auth: Login Route
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await prisma.user.findUnique({ where: { email } });

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email, role: user.role },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3. User Profile: Get & Update
app.get('/api/user/profile', authenticateToken, async (req, res) => {
  try {
    const user = await prisma.user.findUnique({
      where: { id: req.user.id },
      select: { id: true, name: true, email: true, role: true, avatar: true },
    });
    res.json(user);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/user/profile', authenticateToken, async (req, res) => {
  try {
    const { name, email } = req.body;
    const updated = await prisma.user.update({
      where: { id: req.user.id },
      data: { name, email },
      select: { id: true, name: true, email: true, role: true },
    });
    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 4. Analytics Data
app.get('/api/dashboard/analytics', authenticateToken, async (req, res) => {
  try {
    const metrics = await prisma.metric.findMany({ orderBy: { id: 'asc' } });
    res.json(metrics);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));