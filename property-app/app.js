const express = require("express");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const http = require("http");
const { WebSocketServer } = require("ws");
const session = require("express-session");

const app = express();
const PORT = 3000;

const server = http.createServer(app);
const wss = new WebSocketServer({ server });

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

app.use(
  session({
    secret: "property_hub_secure_key_2026",
    resave: false,
    saveUninitialized: true,
    cookie: { secure: false, maxAge: 1000 * 60 * 60 * 8 },
  }),
);

app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  next();
});

if (!fs.existsSync("./uploads")) fs.mkdirSync("./uploads");
if (!fs.existsSync("./data")) fs.mkdirSync("./data");

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, "uploads/"),
  filename: (req, file, cb) =>
    cb(null, Date.now() + path.extname(file.originalname)),
});
const upload = multer({ storage });

const propertiesPath = path.join(__dirname, "data", "properties.json");
const salesPath = path.join(__dirname, "data", "sales.json");
const usersPath = path.join(__dirname, "data", "users.json");

const readJSONFile = (filePath) => {
  try {
    const content = fs.readFileSync(filePath, "utf8");
    return JSON.parse(content || "[]");
  } catch (e) {
    return [];
  }
};

// ==========================================
// MIDDLEWARES
// ==========================================

const requireAuth = (req, res, next) => {
  if (req.session && req.session.user) return next();
  res.redirect("/login");
};

const requireAdmin = (req, res, next) => {
  if (req.session && req.session.user) {
    const { role, username } = req.session.user;
    if (role === "admin" || username.toLowerCase() === "admin") return next();
  }
  res.status(403).render("error", {
    message: "Access Denied: Administrator permissions required.",
  });
};

const broadcastRefresh = () => {
  wss.clients.forEach((client) => {
    if (client.readyState === 1)
      client.send(JSON.stringify({ type: "REFRESH_DATA" }));
  });
};

// ==========================================
// AUTH ROUTES
// ==========================================

app.get("/register", (req, res) =>
  res.render("register", { error: null, success: null }),
);

app.post("/register", (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.render("register", {
      error: "All fields are required.",
      success: null,
    });

  const users = readJSONFile(usersPath);
  if (users.some((u) => u.username.toLowerCase() === username.toLowerCase()))
    return res.render("register", {
      error: "Username already exists.",
      success: null,
    });

  const assignedRole =
    username.trim().toLowerCase() === "admin" ? "admin" : "agent";
  users.push({
    id: "USR-" + Date.now(),
    username: username.trim(),
    password,
    role: assignedRole,
  });
  fs.writeFileSync(usersPath, JSON.stringify(users, null, 2));

  return res.render("register", {
    error: null,
    success: "Account registered! You can now log in.",
  });
});

app.get("/login", (req, res) => res.render("login", { error: null }));

app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const users = readJSONFile(usersPath);
  const match = users.find(
    (u) =>
      u.username.toLowerCase() === username.toLowerCase() &&
      u.password === password,
  );

  if (match) {
    req.session.user = {
      id: match.id,
      username: match.username,
      role:
        match.role ||
        (match.username.toLowerCase() === "admin" ? "admin" : "agent"),
      loginTime: new Date(),
    };
    if (!req.session.enquiries) req.session.enquiries = [];
    return res.redirect("/terminal");
  }
  return res.render("login", { error: "Invalid username or password." });
});

app.get("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/login"));
});

// ==========================================
// HOME
// ==========================================

app.get("/", (req, res) => {
  const properties = readJSONFile(propertiesPath);
  const highlights = [
    {
      title: "New Listings in Gulshan",
      description:
        "Exclusive luxury apartments now available. Limited units — book a viewing today.",
      badge: "Hot Deal",
    },
    {
      title: "Commercial Plots — Bashundhara",
      description:
        "Prime commercial land with approved building plans. Ideal for developers.",
      badge: "Featured",
    },
  ];
  res.render("home", { properties, highlights });
});

// ==========================================
// SALES TERMINAL (Property Enquiry Desk)
// ==========================================

app.get("/terminal", requireAuth, (req, res) => {
  const properties = readJSONFile(propertiesPath);
  const enquiries = req.session.enquiries || [];
  const subtotal = enquiries.reduce((s, i) => s + i.price * i.quantity, 0);

  res.render("dashboard", {
    products: properties.filter((p) => p.status === "Available"),
    cart: enquiries,
    cartTotal: subtotal.toFixed(2),
  });
});

// ==========================================
// ADMIN INVENTORY
// ==========================================

app.get("/admin/inventory", requireAdmin, (req, res) => {
  const properties = readJSONFile(propertiesPath);
  res.render("admin-inventory", { properties });
});

// ==========================================
// ENQUIRY / CART OPERATIONS
// ==========================================

app.post("/cart/add", requireAuth, (req, res) => {
  const { productId } = req.body;
  const properties = readJSONFile(propertiesPath);
  const prop = properties.find((p) => p.id === productId);
  if (!req.session.enquiries) req.session.enquiries = [];

  if (prop) {
    const existing = req.session.enquiries.find((i) => i.id === productId);
    if (existing) {
      existing.quantity += 1;
    } else {
      req.session.enquiries.push({ ...prop, quantity: 1 });
    }
  }
  broadcastRefresh();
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
  broadcastRefresh();
  res.redirect("/terminal");
});

app.post("/cart/remove-all", requireAuth, (req, res) => {
  const { productId } = req.body;
  if (!req.session.enquiries) req.session.enquiries = [];
  req.session.enquiries = req.session.enquiries.filter(
    (i) => i.id !== productId,
  );
  broadcastRefresh();
  res.redirect("/terminal");
});

// ==========================================
// CHECKOUT — RECORD SALE
// ==========================================

app.post("/cart/checkout", requireAuth, (req, res) => {
  const enquiries = req.session.enquiries || [];

  if (enquiries.length === 0) {
    if (req.xhr || req.headers.accept?.includes("json"))
      return res
        .status(400)
        .json({ success: false, message: "No properties selected." });
    return res.redirect("/terminal");
  }

  const { customerName, customerPhone, customerNID, paymentMode, notes } =
    req.body;
  const salesLog = readJSONFile(salesPath);

  enquiries.forEach((item) => {
    salesLog.push({
      saleId: "SALE-" + Date.now() + "-" + Math.floor(Math.random() * 1000),
      saleDate: new Date().toISOString(),
      agentUsername: req.session.user.username,
      // Buyer info
      buyerName: customerName || "Walk-in Client",
      buyerPhone: customerPhone || "N/A",
      buyerNID: customerNID || "N/A",
      paymentMode: paymentMode || "Bank Transfer",
      notes: notes || "",
      // Property info
      propertyId: item.id,
      propertyTitle: item.title,
      propertyType: item.type,
      propertyLocation: item.location,
      price: parseFloat(item.price),
      quantity: parseInt(item.quantity),
      totalAmount: parseFloat((item.price * item.quantity).toFixed(2)),
      imagePath: item.imagePath,
    });

    // Mark property as Sold if quantity sold
    const properties = readJSONFile(propertiesPath);
    const propIdx = properties.findIndex((p) => p.id === item.id);
    if (propIdx !== -1) {
      properties[propIdx].status = "Sold";
      fs.writeFileSync(propertiesPath, JSON.stringify(properties, null, 2));
    }
  });

  fs.writeFileSync(salesPath, JSON.stringify(salesLog, null, 2));
  req.session.enquiries = [];

  broadcastRefresh();

  if (
    req.xhr ||
    req.headers.accept?.includes("json") ||
    req.headers["content-type"]?.includes("application/x-www-form-urlencoded")
  ) {
    return res
      .status(200)
      .json({ success: true, message: "Sale recorded successfully." });
  }
  res.redirect("/checkout-success");
});

// ==========================================
// PROPERTY CRUD (Admin)
// ==========================================

app.post(
  "/product/create",
  requireAdmin,
  upload.single("newProductImage"),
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
    } = req.body;
    const properties = readJSONFile(propertiesPath);

    const newEntry = {
      id: "PROP-" + Date.now(),
      title: newProductName,
      type: propType || "Apartment",
      status: "Available",
      price: parseFloat(newProductPrice),
      area: parseInt(propArea) || 0,
      bedrooms: parseInt(propBeds) || 0,
      bathrooms: parseInt(propBaths) || 0,
      location: propLocation || "",
      description: propDescription || "",
      imagePath: req.file
        ? `/uploads/${req.file.filename}`
        : "https://images.unsplash.com/photo-1545324418-cc1a3fa10c00?w=600",
    };

    properties.push(newEntry);
    fs.writeFileSync(propertiesPath, JSON.stringify(properties, null, 2));
    broadcastRefresh();
    res.redirect("/admin/inventory");
  },
);

app.post(
  "/product/update",
  requireAdmin,
  upload.single("updateProductImage"),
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
    } = req.body;
    let properties = readJSONFile(propertiesPath);
    const idx = properties.findIndex((p) => p.id === productId);

    if (idx !== -1) {
      properties[idx].title = updateProductName;
      properties[idx].price = parseFloat(updateProductPrice);
      properties[idx].type = propType || properties[idx].type;
      properties[idx].status = propStatus || properties[idx].status;
      properties[idx].area = parseInt(propArea) || properties[idx].area;
      properties[idx].bedrooms = parseInt(propBeds) ?? properties[idx].bedrooms;
      properties[idx].bathrooms =
        parseInt(propBaths) ?? properties[idx].bathrooms;
      properties[idx].location = propLocation || properties[idx].location;
      properties[idx].description =
        propDescription || properties[idx].description;
      if (req.file) properties[idx].imagePath = `/uploads/${req.file.filename}`;

      fs.writeFileSync(propertiesPath, JSON.stringify(properties, null, 2));
      broadcastRefresh();
    }
    res.redirect("/admin/inventory");
  },
);

app.post("/product/delete", requireAdmin, (req, res) => {
  const { productId } = req.body;
  let properties = readJSONFile(propertiesPath);
  properties = properties.filter((p) => p.id !== productId);
  fs.writeFileSync(propertiesPath, JSON.stringify(properties, null, 2));

  if (req.session?.enquiries)
    req.session.enquiries = req.session.enquiries.filter(
      (i) => i.id !== productId,
    );

  broadcastRefresh();
  res.redirect("/admin/inventory");
});

// ==========================================
// SALES LOG
// ==========================================

app.get("/sales", requireAdmin, (req, res) => {
  const sales = readJSONFile(salesPath);
  const totalRevenue = sales.reduce((s, i) => s + i.totalAmount, 0);
  res.render("sales-log", { sales: sales.reverse(), totalRevenue });
});

// ==========================================
// MISC
// ==========================================

app.get("/checkout-success", requireAuth, (req, res) =>
  res.render("checkout-success"),
);

app.get("/error", (req, res) =>
  res.render("error", { message: "An unexpected error occurred." }),
);

// ==========================================
// WEBSOCKET
// ==========================================

wss.on("connection", (socket) => {
  console.log("Client connected via WebSocket.");
  socket.on("message", (rawData) => {
    try {
      const data = JSON.parse(rawData);
      if (data.type === "CHAT_MSG") {
        wss.clients.forEach((client) => {
          if (client.readyState === 1)
            client.send(
              JSON.stringify({
                type: "CHAT_MSG",
                sender: data.sender,
                message: data.message,
                timestamp: new Date().toLocaleTimeString([], {
                  hour: "2-digit",
                  minute: "2-digit",
                }),
              }),
            );
        });
      }
    } catch (err) {
      console.error("WebSocket error:", err);
    }
  });
});

server.listen(PORT, () =>
  console.log(`Property Hub running at http://localhost:${PORT}`),
);
