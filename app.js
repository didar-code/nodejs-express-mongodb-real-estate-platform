const express = require("express");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const http = require("http");
const { WebSocketServer } = require("ws");
const session = require("express-session");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const server = http.createServer(app);
const wss = new WebSocketServer({ server });

// ==========================================
// VIEW ENGINE & MIDDLEWARE
// ==========================================
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));
app.use("/uploads", express.static(path.join(__dirname, "uploads")));
app.use(
  session({
    secret: process.env.SESSION_SECRET || "property_hub_secure_2026_key",
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false, maxAge: 1000 * 60 * 60 * 8 },
  })
);

// ==========================================
// ENSURE DIRS & DATA FILES
// ==========================================
["uploads", "data"].forEach((d) => {
  if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
});
[
  "properties",
  "sales",
  "users",
  "enquiries",
  "audit_log",
  "notifications",
  "db_config",
].forEach((name) => {
  const fp = path.join(__dirname, "data", `${name}.json`);
  if (!fs.existsSync(fp)) fs.writeFileSync(fp, "[]");
});


// ==========================================
// MULTER STORAGE
// ==========================================
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, "uploads/"),
  filename: (req, file, cb) =>
    cb(null, Date.now() + path.extname(file.originalname)),
});
const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = /jpeg|jpg|png|webp/;
    const ext = path.extname(file.originalname).toLowerCase();
    if (allowed.test(ext)) return cb(null, true);
    cb(new Error("Only image files allowed (jpeg, jpg, png, webp)."));
  },
});

// ==========================================
// DATA HELPERS
// ==========================================
const DATA = {
  properties: path.join(__dirname, "data", "properties.json"),
  sales: path.join(__dirname, "data", "sales.json"),
  users: path.join(__dirname, "data", "users.json"),
  enquiries: path.join(__dirname, "data", "enquiries.json"),
  audit: path.join(__dirname, "data", "audit_log.json"),
  notifications: path.join(__dirname, "data", "notifications.json"),
  dbConfig: path.join(__dirname, "data", "db_config.json"),
};

function readJSON(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8") || "[]");
  } catch {
    return [];
  }
}

function writeJSON(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
}

// Default database configuration. The app runs safely on JSON files, and can be prepared for MongoDB from Admin > Database.
function ensureDbConfig() {
  const defaultConfig = { mode: "json", mongoUri: "", dbName: "property_hub", updatedAt: null };
  try {
    if (!fs.existsSync(DATA.dbConfig)) {
      writeJSON(DATA.dbConfig, defaultConfig);
      return;
    }
    const currentDbConfig = JSON.parse(fs.readFileSync(DATA.dbConfig, "utf8") || "{}");
    if (Array.isArray(currentDbConfig) || !currentDbConfig || typeof currentDbConfig !== "object") {
      writeJSON(DATA.dbConfig, defaultConfig);
    }
  } catch {
    writeJSON(DATA.dbConfig, defaultConfig);
  }
}
ensureDbConfig();

function getDbConfig() {
  const cfg = readJSON(DATA.dbConfig);
  if (Array.isArray(cfg)) return { mode: "json", mongoUri: "", dbName: "property_hub" };
  return { mode: cfg.mode || "json", mongoUri: cfg.mongoUri || "", dbName: cfg.dbName || "property_hub", updatedAt: cfg.updatedAt || null };
}

function normalizePropertyImages(prop) {
  const images = Array.isArray(prop.images) && prop.images.length ? prop.images : [prop.imagePath].filter(Boolean);
  return { ...prop, images, imagePath: images[0] || prop.imagePath || "https://images.unsplash.com/photo-1545324418-cc1a3fa10c00?w=900" };
}

function hashPassword(pw) {
  return crypto.createHash("sha256").update(pw).digest("hex");
}

function auditLog(action, actor, detail = "") {
  const log = readJSON(DATA.audit);
  log.unshift({
    id: "LOG-" + Date.now(),
    timestamp: new Date().toISOString(),
    actor,
    action,
    detail,
  });
  // Keep last 500 entries
  writeJSON(DATA.audit, log.slice(0, 500));
}

function addNotification(userId, message, type = "info") {
  const notifs = readJSON(DATA.notifications);
  notifs.unshift({
    id: "NOTIF-" + Date.now(),
    userId,
    message,
    type,
    read: false,
    createdAt: new Date().toISOString(),
  });
  writeJSON(DATA.notifications, notifs.slice(0, 200));
}

// ==========================================
// LOCALS MIDDLEWARE
// ==========================================
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  if (req.session.user) {
    const notifs = readJSON(DATA.notifications);
    res.locals.unreadCount = notifs.filter(
      (n) => !n.read && (n.userId === req.session.user.id || n.userId === "all")
    ).length;
  } else {
    res.locals.unreadCount = 0;
  }
  next();
});

// ==========================================
// MIDDLEWARE: AUTH & ROLES
// ==========================================
const requireAuth = (req, res, next) => {
  if (req.session?.user) return next();
  res.redirect("/login");
};

const requireAdmin = (req, res, next) => {
  if (req.session?.user?.role === "admin") return next();
  res.status(403).render("error", {
    message: "Access Denied: Administrator permissions required.",
    backUrl: "/terminal",
  });
};

const requireAgent = (req, res, next) => {
  if (
    req.session?.user?.role === "admin" ||
    req.session?.user?.role === "agent"
  )
    return next();
  res.status(403).render("error", {
    message: "Access Denied.",
    backUrl: "/login",
  });
};

// Rate limiter for login (simple in-memory)
const loginAttempts = {};
const loginRateLimit = (req, res, next) => {
  const ip = req.ip;
  if (!loginAttempts[ip]) loginAttempts[ip] = { count: 0, time: Date.now() };
  if (Date.now() - loginAttempts[ip].time > 15 * 60 * 1000) {
    loginAttempts[ip] = { count: 0, time: Date.now() };
  }
  if (loginAttempts[ip].count >= 10) {
    return res.render("login", {
      error: "Too many login attempts. Try again in 15 minutes.",
    });
  }
  next();
};

// ==========================================
// WEBSOCKET BROADCAST
// ==========================================
function broadcast(data) {
  wss.clients.forEach((c) => {
    if (c.readyState === 1) c.send(JSON.stringify(data));
  });
}

// ==========================================
// AUTH ROUTES
// ==========================================
app.get("/register", (req, res) =>
  res.render("register", { error: null, success: null })
);

app.post("/register", (req, res) => {
  const { username, password, confirmPassword, fullName, phone } = req.body;

  if (!username || !password || !fullName)
    return res.render("register", {
      error: "Username, full name and password are required.",
      success: null,
    });

  if (password !== confirmPassword)
    return res.render("register", {
      error: "Passwords do not match.",
      success: null,
    });

  if (password.length < 6)
    return res.render("register", {
      error: "Password must be at least 6 characters.",
      success: null,
    });

  const users = readJSON(DATA.users);
  if (users.some((u) => u.username.toLowerCase() === username.toLowerCase()))
    return res.render("register", {
      error: "Username already taken.",
      success: null,
    });

  const role =
    username.trim().toLowerCase() === "admin" ? "admin" : "agent";
  const newUser = {
    id: "USR-" + Date.now(),
    username: username.trim(),
    password: hashPassword(password),
    fullName: fullName.trim(),
    phone: phone || "",
    role,
    status: "active",
    createdAt: new Date().toISOString(),
    lastLogin: null,
  };
  users.push(newUser);
  writeJSON(DATA.users, users);
  auditLog("REGISTER", username, `New ${role} registered`);

  return res.render("register", {
    error: null,
    success: "Account created! You can now log in.",
  });
});

app.get("/login", (req, res) => res.render("login", { error: null }));

app.post("/login", loginRateLimit, (req, res) => {
  const { username, password } = req.body;
  const ip = req.ip;
  const users = readJSON(DATA.users);

  const match = users.find(
    (u) =>
      u.username.toLowerCase() === username.toLowerCase() &&
      (u.password === hashPassword(password) ||
        // backward compat: plain passwords
        u.password === password)
  );

  if (!match) {
    loginAttempts[ip] = {
      count: (loginAttempts[ip]?.count || 0) + 1,
      time: loginAttempts[ip]?.time || Date.now(),
    };
    return res.render("login", { error: "Invalid username or password." });
  }

  if (match.status === "suspended") {
    return res.render("login", {
      error: "Your account has been suspended. Contact administrator.",
    });
  }

  loginAttempts[ip] = { count: 0, time: Date.now() };

  // Update last login
  const idx = users.findIndex((u) => u.id === match.id);
  users[idx].lastLogin = new Date().toISOString();
  writeJSON(DATA.users, users);

  req.session.user = {
    id: match.id,
    username: match.username,
    fullName: match.fullName || match.username,
    role: match.role || (match.username.toLowerCase() === "admin" ? "admin" : "agent"),
    loginTime: new Date(),
  };
  req.session.enquiries = [];
  auditLog("LOGIN", match.username, `Login from ${ip}`);

  return res.redirect("/terminal");
});

app.get("/logout", requireAuth, (req, res) => {
  auditLog("LOGOUT", req.session.user?.username || "unknown");
  req.session.destroy(() => res.redirect("/login"));
});

// ==========================================
// HOME (Public)
// ==========================================
app.get("/", (req, res) => {
  let properties = readJSON(DATA.properties).map(normalizePropertyImages);
  const { type, location, q, minPrice, maxPrice, sort } = req.query;
  const sold = properties.filter((p) => p.status === "Sold").length;
  let available = properties.filter((p) => p.status === "Available");

  if (type) available = available.filter((p) => p.type === type);
  if (location) available = available.filter((p) => (p.location || "").toLowerCase().includes(location.toLowerCase()));
  if (minPrice) available = available.filter((p) => Number(p.price || 0) >= Number(minPrice));
  if (maxPrice) available = available.filter((p) => Number(p.price || 0) <= Number(maxPrice));
  if (q) {
    const qLow = q.toLowerCase();
    available = available.filter((p) =>
      (p.title || "").toLowerCase().includes(qLow) ||
      (p.location || "").toLowerCase().includes(qLow) ||
      (p.description || "").toLowerCase().includes(qLow)
    );
  }
  if (sort === "price_asc") available.sort((a, b) => Number(a.price || 0) - Number(b.price || 0));
  if (sort === "price_desc") available.sort((a, b) => Number(b.price || 0) - Number(a.price || 0));
  if (sort === "newest") available.sort((a, b) => String(b.id).localeCompare(String(a.id)));

  const stats = {
    total: properties.length,
    available: properties.filter((p) => p.status === "Available").length,
    sold,
    totalValue: available.reduce((s, p) => s + parseFloat(p.price || 0), 0).toFixed(0),
  };
  const highlights = [
    { title: "Verified Listings", description: "Anonymous visitors can browse, compare, save favourites and send enquiry without login.", badge: "Public" },
    { title: "Premium Property Slider", description: "Homepage images rotate automatically to make the site feel modern and active.", badge: "New" },
    { title: "Admin Database Option", description: "MongoDB URI and database name can be saved from the admin database settings page.", badge: "Dynamic" },
  ];
  const sliderImages = properties.flatMap((p) => (p.images || [p.imagePath]).map((img) => ({ img, title: p.title, location: p.location, price: p.price, id: p.id }))).slice(0, 12);
  const allLocations = [...new Set(properties.map((p) => p.location).filter(Boolean))];
  const allTypes = [...new Set(properties.map((p) => p.type).filter(Boolean))];
  res.render("home", { properties: available, stats, highlights, sliderImages, allLocations, allTypes, filters: { type, location, q, minPrice, maxPrice, sort } });
});

app.get("/property/:id", (req, res) => {
  const prop = readJSON(DATA.properties).map(normalizePropertyImages).find((p) => p.id === req.params.id);
  if (!prop) return res.status(404).render("error", { message: "Property not found.", backUrl: "/" });
  res.render("property-detail", { prop, query: req.query });
});

app.post("/public/enquiry", (req, res) => {
  const { propertyId, name, phone, email, message } = req.body;
  const properties = readJSON(DATA.properties);
  const prop = properties.find((p) => p.id === propertyId);
  if (!prop || !name || !phone) return res.redirect(`/property/${propertyId || ""}?error=Required+information+missing`);
  const enquiries = readJSON(DATA.enquiries);
  enquiries.unshift({
    id: "ENQ-" + Date.now(), propertyId, propertyTitle: prop.title, name: name.trim(), phone: phone.trim(),
    email: email?.trim() || "", message: message?.trim() || "", source: "public", status: "new", createdAt: new Date().toISOString(),
  });
  writeJSON(DATA.enquiries, enquiries.slice(0, 1000));
  addNotification("all", `New public enquiry for ${prop.title} from ${name}`, "info");
  auditLog("PUBLIC_ENQUIRY", name, `${prop.title} — ${phone}`);
  broadcast({ type: "PUBLIC_ENQUIRY" });
  res.redirect(`/property/${propertyId}?success=Enquiry+sent`);
});

// ==========================================
// PROPERTY SEARCH / FILTER API
// ==========================================
app.get("/api/properties", (req, res) => {
  let properties = readJSON(DATA.properties);
  const { type, status, minPrice, maxPrice, location, q, sort } = req.query;

  if (type) properties = properties.filter((p) => p.type === type);
  if (status) properties = properties.filter((p) => p.status === status);
  if (location)
    properties = properties.filter((p) =>
      p.location.toLowerCase().includes(location.toLowerCase())
    );
  if (minPrice)
    properties = properties.filter((p) => p.price >= parseFloat(minPrice));
  if (maxPrice)
    properties = properties.filter((p) => p.price <= parseFloat(maxPrice));
  if (q) {
    const qLow = q.toLowerCase();
    properties = properties.filter(
      (p) =>
        p.title.toLowerCase().includes(qLow) ||
        p.location.toLowerCase().includes(qLow) ||
        p.description?.toLowerCase().includes(qLow)
    );
  }

  if (sort === "price_asc") properties.sort((a, b) => a.price - b.price);
  else if (sort === "price_desc") properties.sort((a, b) => b.price - a.price);
  else if (sort === "newest")
    properties.sort((a, b) => (b.id > a.id ? 1 : -1));

  res.json({ success: true, data: properties, count: properties.length });
});

// ==========================================
// SALES TERMINAL (Agent Dashboard)
// ==========================================
app.get("/terminal", requireAuth, (req, res) => {
  const properties = readJSON(DATA.properties);
  const enquiries = req.session.enquiries || [];
  const subtotal = enquiries.reduce((s, i) => s + i.price * i.quantity, 0);

  // Filter & search support
  const { type, location, q, sort, minPrice, maxPrice } = req.query;
  let filtered = properties.filter((p) => p.status === "Available");

  if (type) filtered = filtered.filter((p) => p.type === type);
  if (location)
    filtered = filtered.filter((p) =>
      p.location.toLowerCase().includes(location.toLowerCase())
    );
  if (minPrice)
    filtered = filtered.filter((p) => p.price >= parseFloat(minPrice));
  if (maxPrice)
    filtered = filtered.filter((p) => p.price <= parseFloat(maxPrice));
  if (q) {
    const qLow = q.toLowerCase();
    filtered = filtered.filter(
      (p) =>
        p.title.toLowerCase().includes(qLow) ||
        p.location.toLowerCase().includes(qLow)
    );
  }
  if (sort === "price_asc") filtered.sort((a, b) => a.price - b.price);
  else if (sort === "price_desc") filtered.sort((a, b) => b.price - a.price);

  // Unique locations for filter dropdown
  const allLocations = [
    ...new Set(properties.map((p) => p.location).filter(Boolean)),
  ];
  const allTypes = [
    ...new Set(properties.map((p) => p.type).filter(Boolean)),
  ];

  res.render("dashboard", {
    products: filtered,
    cart: enquiries,
    cartTotal: subtotal.toFixed(2),
    allLocations,
    allTypes,
    filters: { type, location, q, sort, minPrice, maxPrice },
  });
});

// ==========================================
// ENQUIRY / CART OPERATIONS
// ==========================================
app.post("/cart/add", requireAuth, (req, res) => {
  const { productId } = req.body;
  const properties = readJSON(DATA.properties);
  const prop = properties.find((p) => p.id === productId);
  if (!req.session.enquiries) req.session.enquiries = [];

  if (prop && prop.status === "Available") {
    const existing = req.session.enquiries.find((i) => i.id === productId);
    if (existing) {
      existing.quantity += 1;
    } else {
      req.session.enquiries.push({ ...prop, quantity: 1 });
    }
    broadcast({ type: "REFRESH_DATA" });
  }
  res.redirect("/terminal");
});

app.post("/cart/remove", requireAuth, (req, res) => {
  const { productId } = req.body;
  if (!req.session.enquiries) req.session.enquiries = [];
  const idx = req.session.enquiries.findIndex((i) => i.id === productId);
  if (idx !== -1) {
    if (req.session.enquiries[idx].quantity > 1) {
      req.session.enquiries[idx].quantity -= 1;
    } else {
      req.session.enquiries.splice(idx, 1);
    }
  }
  broadcast({ type: "REFRESH_DATA" });
  res.redirect("/terminal");
});

app.post("/cart/remove-all", requireAuth, (req, res) => {
  const { productId } = req.body;
  if (!req.session.enquiries) req.session.enquiries = [];
  req.session.enquiries = req.session.enquiries.filter(
    (i) => i.id !== productId
  );
  broadcast({ type: "REFRESH_DATA" });
  res.redirect("/terminal");
});

app.post("/cart/clear", requireAuth, (req, res) => {
  req.session.enquiries = [];
  res.redirect("/terminal");
});

// ==========================================
// CHECKOUT — RECORD SALE
// ==========================================
app.post("/cart/checkout", requireAuth, (req, res) => {
  const enquiries = req.session.enquiries || [];

  if (enquiries.length === 0) {
    return res.redirect("/terminal");
  }

  const {
    customerName,
    customerPhone,
    customerEmail,
    customerNID,
    paymentMode,
    advanceAmount,
    notes,
  } = req.body;

  if (!customerName || !customerPhone) {
    return res.redirect("/terminal?error=Buyer+name+and+phone+required");
  }

  const salesLog = readJSON(DATA.sales);
  const receiptId = "RCP-" + Date.now();

  enquiries.forEach((item, idx) => {
    const saleId =
      "SALE-" + Date.now() + "-" + idx + "-" + Math.floor(Math.random() * 9999);

    salesLog.push({
      saleId,
      receiptId,
      saleDate: new Date().toISOString(),
      agentId: req.session.user.id,
      agentUsername: req.session.user.username,
      agentFullName: req.session.user.fullName,
      // Buyer
      buyerName: customerName.trim(),
      buyerPhone: customerPhone.trim(),
      buyerEmail: customerEmail?.trim() || "",
      buyerNID: customerNID?.trim() || "",
      paymentMode: paymentMode || "Bank Transfer",
      advanceAmount: parseFloat(advanceAmount) || 0,
      notes: notes?.trim() || "",
      // Property
      propertyId: item.id,
      propertyTitle: item.title,
      propertyType: item.type,
      propertyLocation: item.location,
      price: parseFloat(item.price),
      quantity: parseInt(item.quantity),
      totalAmount: parseFloat((item.price * item.quantity).toFixed(2)),
      imagePath: item.imagePath,
      status: "confirmed",
    });

    // Mark property as Sold
    const properties = readJSON(DATA.properties);
    const propIdx = properties.findIndex((p) => p.id === item.id);
    if (propIdx !== -1) {
      properties[propIdx].status = "Sold";
      properties[propIdx].soldDate = new Date().toISOString();
      properties[propIdx].soldTo = customerName.trim();
      writeJSON(DATA.properties, properties);
    }
  });

  writeJSON(DATA.sales, salesLog);
  req.session.enquiries = [];

  // Notify all agents/admins
  addNotification(
    "all",
    `New sale by ${req.session.user.username}: ${enquiries.length} property(s) sold to ${customerName}`,
    "success"
  );

  auditLog(
    "SALE_CONFIRMED",
    req.session.user.username,
    `Receipt ${receiptId} — ${enquiries.length} item(s) — Buyer: ${customerName}`
  );

  broadcast({ type: "NEW_SALE", receiptId });

  res.redirect("/checkout-success?receipt=" + receiptId);
});

// ==========================================
// ADMIN: INVENTORY
// ==========================================
app.get("/admin/inventory", requireAdmin, (req, res) => {
  const properties = readJSON(DATA.properties);
  const { type, status, q } = req.query;
  let filtered = [...properties];
  if (type) filtered = filtered.filter((p) => p.type === type);
  if (status) filtered = filtered.filter((p) => p.status === status);
  if (q) {
    const qLow = q.toLowerCase();
    filtered = filtered.filter(
      (p) =>
        p.title.toLowerCase().includes(qLow) ||
        p.location.toLowerCase().includes(qLow)
    );
  }
  const allTypes = [...new Set(properties.map((p) => p.type).filter(Boolean))];
  res.render("admin-inventory", {
    properties: filtered,
    allTypes,
    filters: { type, status, q },
    totalCount: properties.length,
    availableCount: properties.filter((p) => p.status === "Available").length,
  });
});

// ==========================================
// PROPERTY CRUD
// ==========================================
app.post(
  "/product/create",
  requireAdmin,
  upload.array("newProductImage", 8),
  (req, res) => {
    const {
      newProductName,
      newProductPrice,
      propType,
      propArea,
      propBeds,
      propBaths,
      propLocation,
      propDescription,
      propFloor,
      propFacing,
    } = req.body;

    if (!newProductName || !newProductPrice || !propLocation) {
      return res.redirect("/admin/inventory?error=Name,+price+and+location+are+required");
    }

    const properties = readJSON(DATA.properties);
    const newEntry = {
      id: "PROP-" + Date.now(),
      title: newProductName.trim(),
      type: propType || "Apartment",
      status: "Available",
      price: parseFloat(newProductPrice),
      area: parseInt(propArea) || 0,
      bedrooms: parseInt(propBeds) || 0,
      bathrooms: parseInt(propBaths) || 0,
      floor: propFloor?.trim() || "",
      facing: propFacing?.trim() || "",
      location: propLocation.trim(),
      description: propDescription?.trim() || "",
      images: req.files && req.files.length ? req.files.map((f) => `/uploads/${f.filename}`) : ["https://images.unsplash.com/photo-1545324418-cc1a3fa10c00?w=600"],
      imagePath: req.files && req.files.length ? `/uploads/${req.files[0].filename}` : "https://images.unsplash.com/photo-1545324418-cc1a3fa10c00?w=600",
      createdAt: new Date().toISOString(),
      createdBy: req.session.user.username,
    };

    properties.push(newEntry);
    writeJSON(DATA.properties, properties);
    auditLog("PROPERTY_CREATED", req.session.user.username, `${newEntry.title} @ ${newEntry.location}`);
    addNotification("all", `New property listed: ${newEntry.title} in ${newEntry.location}`, "info");
    broadcast({ type: "REFRESH_DATA" });
    res.redirect("/admin/inventory");
  }
);

app.post(
  "/product/update",
  requireAdmin,
  upload.array("updateProductImage", 8),
  (req, res) => {
    const {
      productId,
      updateProductName,
      updateProductPrice,
      propType,
      propArea,
      propBeds,
      propBaths,
      propLocation,
      propDescription,
      propStatus,
      propFloor,
      propFacing,
    } = req.body;

    let properties = readJSON(DATA.properties);
    const idx = properties.findIndex((p) => p.id === productId);

    if (idx !== -1) {
      const old = { ...properties[idx] };
      properties[idx] = {
        ...properties[idx],
        title: updateProductName || properties[idx].title,
        price: parseFloat(updateProductPrice) || properties[idx].price,
        type: propType || properties[idx].type,
        status: propStatus || properties[idx].status,
        area: parseInt(propArea) || properties[idx].area,
        bedrooms: parseInt(propBeds) ?? properties[idx].bedrooms,
        bathrooms: parseInt(propBaths) ?? properties[idx].bathrooms,
        floor: propFloor?.trim() || properties[idx].floor || "",
        facing: propFacing?.trim() || properties[idx].facing || "",
        location: propLocation || properties[idx].location,
        description: propDescription || properties[idx].description,
        updatedAt: new Date().toISOString(),
        updatedBy: req.session.user.username,
        images: req.files && req.files.length ? req.files.map((f) => `/uploads/${f.filename}`) : (properties[idx].images || [properties[idx].imagePath].filter(Boolean)),
        imagePath: req.files && req.files.length ? `/uploads/${req.files[0].filename}` : properties[idx].imagePath,
      };
      writeJSON(DATA.properties, properties);
      auditLog("PROPERTY_UPDATED", req.session.user.username, `ID: ${productId} — ${old.title}`);
      broadcast({ type: "REFRESH_DATA" });
    }
    res.redirect("/admin/inventory");
  }
);

app.post("/product/delete", requireAdmin, (req, res) => {
  const { productId } = req.body;
  let properties = readJSON(DATA.properties);
  const prop = properties.find((p) => p.id === productId);
  if (!prop)
    return res.redirect("/admin/inventory?error=Property+not+found");

  if (prop.status === "Sold") {
    return res.redirect("/admin/inventory?error=Cannot+delete+a+sold+property");
  }

  properties = properties.filter((p) => p.id !== productId);
  writeJSON(DATA.properties, properties);

  if (req.session?.enquiries)
    req.session.enquiries = req.session.enquiries.filter(
      (i) => i.id !== productId
    );

  auditLog("PROPERTY_DELETED", req.session.user.username, `${prop.title} @ ${prop.location}`);
  broadcast({ type: "REFRESH_DATA" });
  res.redirect("/admin/inventory");
});

// ==========================================
// ADMIN: DATABASE SETTINGS
// ==========================================
app.get("/admin/database", requireAdmin, (req, res) => {
  res.render("admin-database", { config: getDbConfig(), query: req.query });
});

app.post("/admin/database", requireAdmin, (req, res) => {
  const { mode, mongoUri, dbName } = req.body;
  const safeConfig = {
    mode: mode === "mongodb" ? "mongodb" : "json",
    mongoUri: mongoUri?.trim() || "",
    dbName: dbName?.trim() || "property_hub",
    updatedAt: new Date().toISOString(),
    updatedBy: req.session.user.username,
  };
  writeJSON(DATA.dbConfig, safeConfig);
  auditLog("DATABASE_SETTINGS_UPDATED", req.session.user.username, `Mode: ${safeConfig.mode}; DB: ${safeConfig.dbName}`);
  res.redirect("/admin/database?saved=1");
});

// ==========================================
// SALES LOG (Admin)
// ==========================================
app.get("/sales", requireAdmin, (req, res) => {
  let sales = readJSON(DATA.sales);
  const { agent, paymentMode, dateFrom, dateTo, q } = req.query;

  if (agent) sales = sales.filter((s) => s.agentUsername === agent);
  if (paymentMode) sales = sales.filter((s) => s.paymentMode === paymentMode);
  if (dateFrom)
    sales = sales.filter((s) => new Date(s.saleDate) >= new Date(dateFrom));
  if (dateTo)
    sales = sales.filter(
      (s) => new Date(s.saleDate) <= new Date(dateTo + "T23:59:59")
    );
  if (q) {
    const qLow = q.toLowerCase();
    sales = sales.filter(
      (s) =>
        s.buyerName.toLowerCase().includes(qLow) ||
        s.propertyTitle.toLowerCase().includes(qLow) ||
        s.saleId.toLowerCase().includes(qLow)
    );
  }

  const totalRevenue = sales.reduce((s, i) => s + (i.totalAmount || 0), 0);
  const allAgents = [...new Set(readJSON(DATA.sales).map((s) => s.agentUsername))];
  const paymentModes = [...new Set(readJSON(DATA.sales).map((s) => s.paymentMode))];

  // Monthly summary
  const monthlySummary = {};
  sales.forEach((s) => {
    const month = s.saleDate?.substring(0, 7) || "Unknown";
    if (!monthlySummary[month])
      monthlySummary[month] = { count: 0, revenue: 0 };
    monthlySummary[month].count++;
    monthlySummary[month].revenue += s.totalAmount || 0;
  });

  res.render("sales-log", {
    sales: sales.reverse(),
    totalRevenue,
    allAgents,
    paymentModes,
    monthlySummary,
    filters: { agent, paymentMode, dateFrom, dateTo, q },
  });
});

// ==========================================
// ADMIN: USERS MANAGEMENT
// ==========================================
app.get("/admin/users", requireAdmin, (req, res) => {
  const users = readJSON(DATA.users).map((u) => ({ ...u, password: undefined }));
  res.render("admin-users", { users });
});

app.post("/admin/users/toggle-status", requireAdmin, (req, res) => {
  const { userId } = req.body;
  const users = readJSON(DATA.users);
  const idx = users.findIndex((u) => u.id === userId);
  if (idx !== -1 && users[idx].username !== "admin") {
    const prev = users[idx].status || "active";
    users[idx].status = prev === "active" ? "suspended" : "active";
    writeJSON(DATA.users, users);
    auditLog(
      "USER_STATUS_CHANGED",
      req.session.user.username,
      `${users[idx].username}: ${prev} → ${users[idx].status}`
    );
  }
  res.redirect("/admin/users");
});

app.post("/admin/users/change-role", requireAdmin, (req, res) => {
  const { userId, newRole } = req.body;
  const users = readJSON(DATA.users);
  const idx = users.findIndex((u) => u.id === userId);
  if (idx !== -1 && users[idx].username !== "admin") {
    const prev = users[idx].role;
    users[idx].role = newRole;
    writeJSON(DATA.users, users);
    auditLog(
      "USER_ROLE_CHANGED",
      req.session.user.username,
      `${users[idx].username}: ${prev} → ${newRole}`
    );
  }
  res.redirect("/admin/users");
});

// ==========================================
// ADMIN: AUDIT LOG
// ==========================================
app.get("/admin/audit", requireAdmin, (req, res) => {
  const log = readJSON(DATA.audit);
  res.render("admin-audit", { log });
});

// ==========================================
// ADMIN: DASHBOARD ANALYTICS
// ==========================================
app.get("/admin/analytics", requireAdmin, (req, res) => {
  const sales = readJSON(DATA.sales);
  const properties = readJSON(DATA.properties);
  const users = readJSON(DATA.users);

  const totalRevenue = sales.reduce((s, i) => s + (i.totalAmount || 0), 0);
  const totalSales = sales.length;
  const avgSaleValue = totalSales ? totalRevenue / totalSales : 0;

  // Sales by type
  const byType = {};
  sales.forEach((s) => {
    byType[s.propertyType] = (byType[s.propertyType] || 0) + s.totalAmount;
  });

  // Sales by agent
  const byAgent = {};
  sales.forEach((s) => {
    if (!byAgent[s.agentUsername])
      byAgent[s.agentUsername] = { count: 0, revenue: 0 };
    byAgent[s.agentUsername].count++;
    byAgent[s.agentUsername].revenue += s.totalAmount;
  });

  // Sales by payment mode
  const byPayment = {};
  sales.forEach((s) => {
    byPayment[s.paymentMode] = (byPayment[s.paymentMode] || 0) + 1;
  });

  // Monthly revenue (last 12 months)
  const monthly = {};
  sales.forEach((s) => {
    const m = s.saleDate?.substring(0, 7);
    if (m) {
      if (!monthly[m]) monthly[m] = { revenue: 0, count: 0 };
      monthly[m].revenue += s.totalAmount;
      monthly[m].count++;
    }
  });

  res.render("admin-analytics", {
    totalRevenue,
    totalSales,
    avgSaleValue,
    byType,
    byAgent,
    byPayment,
    monthly,
    totalProperties: properties.length,
    availableProperties: properties.filter((p) => p.status === "Available").length,
    totalAgents: users.filter((u) => u.role === "agent").length,
  });
});

// ==========================================
// NOTIFICATIONS
// ==========================================
app.get("/notifications", requireAuth, (req, res) => {
  const notifs = readJSON(DATA.notifications).filter(
    (n) =>
      n.userId === req.session.user.id || n.userId === "all"
  );
  // Mark all as read
  const all = readJSON(DATA.notifications);
  all.forEach((n) => {
    if (n.userId === req.session.user.id || n.userId === "all") n.read = true;
  });
  writeJSON(DATA.notifications, all);
  res.render("notifications", { notifications: notifs });
});

// ==========================================
// API: PROPERTY DETAILS (JSON)
// ==========================================
app.get("/api/property/:id", requireAuth, (req, res) => {
  const properties = readJSON(DATA.properties);
  const prop = properties.find((p) => p.id === req.params.id);
  if (!prop) return res.status(404).json({ success: false, message: "Not found" });
  res.json({ success: true, data: prop });
});

// ==========================================
// API: SALES EXPORT (CSV)
// ==========================================
app.get("/api/sales/export", requireAdmin, (req, res) => {
  const sales = readJSON(DATA.sales);
  const headers = [
    "Sale ID", "Receipt ID", "Sale Date", "Agent", "Buyer Name",
    "Buyer Phone", "Buyer Email", "Buyer NID", "Payment Mode",
    "Advance Amount", "Property", "Type", "Location", "Price",
    "Quantity", "Total Amount", "Notes",
  ];

  const rows = sales.map((s) =>
    [
      s.saleId, s.receiptId || "", s.saleDate, s.agentUsername,
      s.buyerName, s.buyerPhone, s.buyerEmail || "", s.buyerNID,
      s.paymentMode, s.advanceAmount || 0, s.propertyTitle,
      s.propertyType, s.propertyLocation, s.price, s.quantity,
      s.totalAmount, `"${(s.notes || "").replace(/"/g, "'")}"`,
    ].join(",")
  );

  const csv = [headers.join(","), ...rows].join("\n");
  res.setHeader("Content-Type", "text/csv");
  res.setHeader(
    "Content-Disposition",
    `attachment; filename="sales_export_${Date.now()}.csv"`
  );
  res.send(csv);
});

// ==========================================
// MISC
// ==========================================
app.get("/checkout-success", requireAuth, (req, res) =>
  res.render("checkout-success", { receiptId: req.query.receipt || "" })
);

app.get("/error", (req, res) =>
  res.render("error", {
    message: req.query.msg || "An unexpected error occurred.",
    backUrl: "/",
  })
);

// 404
app.use((req, res) => {
  res.status(404).render("error", {
    message: "Page not found.",
    backUrl: "/",
  });
});

// Global error handler
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).render("error", {
    message: err.message || "Internal server error.",
    backUrl: "/",
  });
});

// ==========================================
// WEBSOCKET
// ==========================================
wss.on("connection", (socket) => {
  console.log("WS client connected");
  socket.on("message", (rawData) => {
    try {
      const data = JSON.parse(rawData);
      if (data.type === "CHAT_MSG") {
        broadcast({
          type: "CHAT_MSG",
          sender: data.sender,
          message: data.message,
          timestamp: new Date().toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
          }),
        });
      }
    } catch (err) {
      console.error("WS error:", err);
    }
  });
});

server.listen(PORT, () =>
  console.log(`Property Hub running at http://localhost:${PORT}`)
);
