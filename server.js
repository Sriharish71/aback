
const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

const app = express();
app.use(express.json());
app.use(cookieParser());

const JWT_SECRET = "key";
const staffList = [];
const patients = [];

// Register
app.post("/api/staff/register", (req, res) => {
  const { name, email, password } = req.body;

  bcrypt.hash(password, 10, (err, hash) => {
    staffList.push({ id: staffList.length + 1, name, email, password: hash });
    res.send("Registered");
  });
});

// Login
app.post("/api/staff/login", (req, res) => {
  const s = staffList.find(x => x.email === req.body.email);

  bcrypt.compare(req.body.password, s.password, (err, ok) => {
    if (!ok) return res.send("Wrong password");
 
    const token = jwt.sign({ id: s.id, name: s.name }, JWT_SECRET, { expiresIn: "1h" });

    res.cookie("staff_token", token, {
      httpOnly: true,
      sameSite: "strict",
      secure: false,
      maxAge: 3600000,
    });

    res.json({ success: true, message: "Staff login successful", staff: s.name });
  });
});

// Middleware
function auth(req, res, next) {
  const token = req.cookies.staff_token;

  jwt.verify(token, JWT_SECRET, (err, data) => {
    if (err) return res.send("Login first");
    req.staff = data;
    next();
  });
}

// Add patient
app.post("/api/patients", auth, (req, res) => {
  const p = { id: patients.length + 1, ...req.body };
  patients.push(p);
  res.send(p);
});

// Get all patients
app.get("/api/patients", auth, (req, res) => {
  res.send(patients);
});



// Logout
app.post("/api/staff/logout", (req, res) => {
  res.clearCookie("staff_token");
  res.send("Logged out");
}); 

app.listen(3000,()=>{
  console.log(`server is running at 30000`)
}); 