const express = require('express');
const path = require('path');
const bodyParser = require('body-parser');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const fs = require('fs');

const SECRET = process.env.SECRET || 'supersecretkey';

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

const dbFile = path.join(__dirname, 'backend', 'db.sqlite');
if (!fs.existsSync(path.join(__dirname, 'backend'))){
    fs.mkdirSync(path.join(__dirname, 'backend'));
}
const db = new sqlite3.Database(dbFile);

// Create tables
db.serialize(()=>{
  db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, password TEXT)`);
  db.run(`CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, price REAL, description TEXT)`);
  db.run(`CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY AUTOINCREMENT, userId INTEGER, items TEXT, status TEXT, createdAt DATETIME DEFAULT CURRENT_TIMESTAMP)`);
});

// Seed products
db.get("SELECT COUNT(*) as c FROM products", (err,row)=>{
  if(!err && row.c===0){
    const stmt = db.prepare("INSERT INTO products(name,price,description) VALUES(?,?,?)");
    const items = [
      ['Combo Pollo', 8.99, 'Combo con pollo, papas y bebida'],
      ['Hamburguesa Clásica', 6.5, 'Carne, lechuga, tomate y queso'],
      ['Papas Fritas', 2.5, 'Papas crujientes'],
      ['Refresco', 1.5, 'Bebida 500ml']
    ];
    for(const it of items) stmt.run(it[0], it[1], it[2]);
    stmt.finalize();
  }
});

app.post('/api/register', async (req,res)=>{
  const {email,password} = req.body;
  if(!email||!password) return res.status(400).json({error:'Faltan datos'});
  const hash = await bcrypt.hash(password,10);
  db.run("INSERT INTO users(email,password) VALUES(?,?)",[email,hash],function(err){
    if(err) return res.status(400).json({error:err.message});
    res.json({ok:true, id:this.lastID});
  });
});

app.post('/api/login', (req,res)=>{
  const {email,password} = req.body;
  db.get("SELECT * FROM users WHERE email=?", [email], async (err,user)=>{
    if(err || !user) return res.status(400).json({error:'Credenciales inválidas'});
    const match = await bcrypt.compare(password, user.password);
    if(!match) return res.status(400).json({error:'Credenciales inválidas'});
    const token = jwt.sign({id:user.id,email}, SECRET, {expiresIn:'7d'});
    res.json({ok:true, token});
  });
});

app.get('/api/products', (req,res)=>{
  db.all("SELECT * FROM products", (err,rows)=>{
    if(err) return res.status(500).json({error:err.message});
    res.json(rows);
  });
});

function verifyToken(req,res,next){
  const auth = req.headers.authorization;
  if(!auth) return res.status(401).json({error:'No autorizado'});
  const token = auth.split(' ')[1];
  jwt.verify(token, SECRET, (err, decoded)=>{
    if(err) return res.status(401).json({error:'Token inválido'});
    req.user = decoded;
    next();
  });
}

app.post('/api/orders', verifyToken, (req,res)=>{
  const userId = req.user.id;
  const {items} = req.body;
  const itemsStr = JSON.stringify(items||[]);
  db.run("INSERT INTO orders(userId,items,status) VALUES(?,?,?)",[userId,itemsStr,'pendiente'], function(err){
    if(err) return res.status(500).json({error:err.message});
    res.json({ok:true, orderId:this.lastID});
  });
});

app.get('/api/orders/:id', verifyToken, (req,res)=>{
  const id = req.params.id;
  db.get("SELECT * FROM orders WHERE id=?", [id], (err,row)=>{
    if(err||!row) return res.status(404).json({error:'No encontrado'});
    row.items = JSON.parse(row.items);
    res.json(row);
  });
});

app.get('/api/myorders', verifyToken, (req,res)=>{
  const userId = req.user.id;
  db.all("SELECT * FROM orders WHERE userId=?", [userId], (err,rows)=>{
    if(err) return res.status(500).json({error:err.message});
    rows.forEach(r=> r.items = JSON.parse(r.items));
    res.json(rows);
  });
});

app.get('/', (req,res)=>{
  res.sendFile(path.join(__dirname,'public','index.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, ()=> console.log(`Servidor corriendo en port ${PORT}`));
