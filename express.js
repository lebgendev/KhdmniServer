import express from 'express';
import dotenv from "dotenv";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs"
dotenv.config();
import pool from './db.js';
import str_to_vec from './str2vec.js';
import redis from "redis";
import rateLimit from 'express-rate-limit';
import { pfpUpload, resumeUpload } from './storage.js';

const redisClient = redis.createClient({url: process.env.REDIS_URL});

redisClient.on("connect", () => {
    console.log("Redis Connection Established!");
});


redisClient.on("error", (err) => {
    console.log("Redis Error: ", err);
});


await redisClient.connect();



const app = express();

app.use(express.json());

const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, 
    max: 100, 
    standardHeaders: 'draft-7', 
    legacyHeaders: false, 
});

app.use(limiter);

const jwtRefresh = process.env.JWT_REFRESH_SECRET_KEY;
const jwtAccess = process.env.JWT_ACCESS_SECRET_KEY;

const redis_recommendation_TTL = 60*60*24;

async function checkImageExists(link){
    try{
        const res = await fetch(link, {method: "HEAD"});
        console.log(res);
        return response.ok
    } catch (e){
        return false;
    }
}

function generateRefreshJWT(uid){

    let jwtSecretKey = process.env.JWT_REFRESH_SECRET_KEY;
    if (!jwtSecretKey) {
        throw new Error("JWT_SECRET_KEY is not defined in environment variables");
    }
    let data = {
        uid: uid
    };

    const token = jwt.sign(data, jwtSecretKey, { expiresIn: '7d' });
    return token;
}

function generateAccessJWT(uid, role){

    let jwtSecretKey = process.env.JWT_ACCESS_SECRET_KEY;
    if (!jwtSecretKey) {
        throw new Error("JWT_SECRET_KEY is not defined in environment variables");
    }
    let data = {
        uid: uid,
        role: role
    };

    const token = jwt.sign(data, jwtSecretKey, { expiresIn: '15m' });
    return token;
}

function validateToken(token, secret){
    try {
        return jwt.verify(token, secret);
    } catch (error) {
        console.error("Token validation failed:", error.message);
        return null; 
    }
}

function validateEmail(email){
    const regex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    return regex.test(email);
}

function validateUsername(username){
    const regex = /^(?![_-])(?!.*[_-]{2})[a-zA-Z0-9_-]{3,16}(?<![_-])$/;
    return regex.test(username);

}

async function hashPassword(password) {
  const salt = await bcrypt.genSalt(10);
  const hashedPassword = await bcrypt.hash(password, salt);
  return hashedPassword;
}

async function comparePassword(inputPassword, storedHash) {
  const isMatch = await bcrypt.compare(inputPassword, storedHash);
  return isMatch; 
}


app.post("/user/validateToken", async (req, res) => {


    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){
            return res.send({
                refreshToken: generateRefreshJWT(verified.uid),
                accessToken: generateAccessJWT(verified.uid, verified.role)
            });
        } else {
            const ver = validateToken(token, jwtRefresh);
            if(ver){
                const {rows} = await pool.query(`
                SELECT * FROM users WHERE uid = $1
                `, [ver.uid]);
                if(rows.length <= 0){
                    return res.status(401).send("Invalid Token");
                }
                return res.send({
                    refreshToken: generateRefreshJWT(ver.uid),
                    accessToken: generateAccessJWT(ver.uid, rows[0].role)
                });
            } else {
                return res.status(401).send("Invalid Token");
            }
        }


    } catch (error) {
        return res.status(401).send("Invalid Token");
    }
});

app.post("/user/login", async (req, res) => {
    let {email, password} = req.body;
    console.log(email, password);
    if(!validateEmail(email)){
        console.log("invalid email");
        return res.status(400).send("Email is invalid!");
    }
    if(!email || !password || email.length === 0 || password.length === 0){
        console.log("invalid input");
        return res.status(400).send("Invalid Input");
    }
    try{
        email = email.toLowerCase();
        const {rows} = await pool.query(`
        SELECT * FROM users WHERE email = $1
        `, [email]);

        if(rows.length === 0){
            console.log("email doesnt exist");
            return res.status(404).send("Email doesn't exist!");
        }

        const cand = rows[0];

        const match = await comparePassword(password, cand.password);

        if(match){
            return res.send({refreshToken: generateRefreshJWT(cand.uid), accessToken: generateAccessJWT(cand.uid, cand.role)});
        } else {
            console.log("incorrect pwd");
            return res.status(401).send("Incorrect Password");
        }


    } catch (e) {
        console.log("smth wong");
        return res.status(500).send("Service Unavailable");
    }
    
    
    
});


app.post("/user/register", async (req, res) => {
    let {email, password, username, role, birth_day, birth_month, birth_year} = req.body;

    const day = parseInt(birth_day, 10);
    const month = parseInt(birth_month, 10);
    const year = parseInt(birth_year, 10);

    if (isNaN(day) || isNaN(month) || isNaN(year)) {
        return res.status(400).send("Birth date must be valid numbers" );
    }

    if (month < 1 || month > 12 || day < 1 || day > 31) {
        return res.status(400).send("Invalid calendar month or day" );
    }

    const currentYear = new Date().getFullYear();
    if (year < currentYear - 120 || year > currentYear) {
        return res.status(400).send("Invalid birth year");
    }

    if(!Number.isInteger(day) || !Number.isInteger(month) || !Number.isInteger(year)){
        console.log("invalid date");
        return res.status(400).send("Invalid Date");
    }

    if (!email || !password || !username || !role ||
        email.length === 0 || password.length === 0 || username.length === 0 || role.length === 0) {
        console.log("invalid input");
        return res.status(400).send("Invalid Input");
    }

    if(!validateUsername(username)){
        return res.status(400).send("Invalid Username");
    }

    role = role.toLowerCase();
    if(role !== "candidate" && role !== "employer" && role !== "company"){
        console.log("invalid role");
        return res.status(400).send("Invalid Role");
    }
    try{
        username = username.toLowerCase().trim();
        email = email.toLowerCase().trim();
        if(!validateEmail(email)){
            console.log("invalid email");
            return res.status(400).send("Email is invalid!");
        }
        const {rows: emailRows} = await pool.query(`
        SELECT * FROM users WHERE email = $1 OR username = $2
        `, [email, username]);

        if(emailRows.length > 0){
            console.log("email or username alrdy used");
            return res.status(404).send("Email/Username already in use!");
        }

        const hash = await hashPassword(password);

        const {rows: insertRows} = await pool.query(`
            INSERT INTO users (email, password, username, role, birth_day, birth_month, birth_year) VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING uid, role
            `, [email, hash, username, role, day, month, year]);

        if(insertRows && insertRows.length > 0){
            return res.send({refreshToken: generateRefreshJWT(insertRows[0].uid), accessToken: generateAccessJWT(insertRows[0].uid, insertRows[0].role)});
        } else {
            return res.status(401).send("Registration Failed");
        }


    } catch (e) {
        console.log(e);
        return res.status(500).send("Something went wrong");
    } 
});


app.get("/user/getProfile", async (req, res) => {


    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];
        console.log(token);



        const verified = validateToken(token, jwtAccess);
        if(verified){

            const cached = JSON.parse(await redisClient.get(`user:${verified.uid}`));

            if(cached?.uid){

                console.log(cached);
                console.log("Using Cached Profile for user", verified.uid);

                return res.send({
                    accessToken: generateAccessJWT(verified.uid, cached.role),
                    data: {uid: cached.uid, username: cached.username, bio: cached.bio, email: cached.email}
                });
            } else {

                console.log("Using Database Profile for user", verified.uid);
                const {rows} = await pool.query(`
                SELECT * FROM users WHERE uid = $1
                `, [verified.uid]);
                if(!rows || rows.length <= 0){
                    return res.status(401).send("Data Fetching Failed");
                }
                await redisClient.set(`user:${verified.uid}`, JSON.stringify(rows[0]));
                await redisClient.expire(`user:${verified.uid}`, 15*60);
                return res.send({
                    accessToken: generateAccessJWT(verified.uid, rows[0].role),
                    data: {uid: rows[0].uid, username: rows[0].username, bio: rows[0].bio, email: rows[0].email}
                });
            }

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){
            const cached = JSON.parse(await redisClient.get(`user:${ver.uid}`));
            if(cached?.uid){
                return res.send({
                    accessToken: generateAccessJWT(ver.uid, cached.role),
                    data: {uid: cached.uid, username: cached.username, bio: cached.bio, email: cached.email}
                });
            } else {
                const {rows} = await pool.query(`
                SELECT * FROM users WHERE uid = $1
                `, [ver.uid]);
                if(!rows || rows.length <= 0){
                    return res.status(401).send("Data Fetching Failed");
                }
                await redisClient.set(`user:${ver.uid}`, JSON.stringify(rows[0]));
                await redisClient.expire(`user:${ver.uid}`, 15*60);

                return res.send({
                    accessToken: generateAccessJWT(ver.uid, rows[0].role),
                    data: {uid: rows[0].uid, username: rows[0].username, bio: rows[0].bio, email: rows[0].email}
                });
            }
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log("ERROOOOR");
        console.log(error);
        return res.status(401).send("Something went wrong");
    }
});

app.post("/user/changeUsername", async (req, res) => {

    let {username} = req.body;

    if(!username || username.length === 0 || username.length > 30) return res.status(400).send("Invalid Username Length");
    if(username.contains(" ")) return res.status(400).send("Username musn't include spaces");

    const cleanUsername = username.replace(/(?!\d)\p{Emoji}/gu, '').trim();

   try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){

            const embed = JSON.stringify(await str_to_vec(cleanBio));

            const {rows} = await pool.query(`UPDATE users SET bio = $1, embedding = $2 WHERE uid = $3 RETURNING role;  
            `, [cleanBio, embed, verified.uid]);
            if(!rows || rows.rowCount === 0 || rows.length === 0){
                return res.status(401).send("Failed to Update");
            }

            await redisClient.del(`user:${verified.uid}`);

            return res.send({
                accessToken: generateAccessJWT(verified.uid, rows[0].role)
            });
        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){

            const embed = JSON.stringify(await str_to_vec(cleanBio));

            const {rows} = await pool.query(`UPDATE users SET bio = $1, embedding = $2 WHERE uid = $3 RETURNING role;  
            `, [cleanBio, embed, ver.uid]);
            if(!rows || rows.rowCount === 0 || rows.length === 0){
                return res.status(401).send("Failed to Update");
            }

            await redisClient.del(`user:${ver.uid}`);

            return res.send({
                accessToken: generateAccessJWT(ver.uid, rows[0].role)
            });
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log(error);
        return res.status(401).send("Something went wrong");
    } 
});

app.post("/user/changeBio", async (req, res) => {

    let {bio} = req.body;

    if(!bio || bio.length === 0 || bio.length > 255) return res.status(400).send("Invalid Bio Length");

    const cleanBio = bio.replace(/(?!\d)\p{Emoji}/gu, '').trim();

   try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){

            const embed = JSON.stringify(await str_to_vec(cleanBio));

            const {rows} = await pool.query(`UPDATE users SET bio = $1, embedding = $2 WHERE uid = $3 RETURNING role;  
            `, [cleanBio, embed, verified.uid]);
            if(!rows || rows.rowCount === 0 || rows.length === 0){
                return res.status(401).send("Failed to Update");
            }

            await redisClient.del(`user:${verified.uid}`);

            return res.send({
                accessToken: generateAccessJWT(verified.uid, rows[0].role)
            });
        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){

            const embed = JSON.stringify(await str_to_vec(cleanBio));

            const {rows} = await pool.query(`UPDATE users SET bio = $1, embedding = $2 WHERE uid = $3 RETURNING role;  
            `, [cleanBio, embed, ver.uid]);
            if(!rows || rows.rowCount === 0 || rows.length === 0){
                return res.status(401).send("Failed to Update");
            }

            await redisClient.del(`user:${ver.uid}`);

            return res.send({
                accessToken: generateAccessJWT(ver.uid, rows[0].role)
            });
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log(error);
        return res.status(401).send("Something went wrong");
    } 
});


app.post("/user/changePfp", pfpUpload.single("avatar"), async (req, res) => {

    try {


        if (!req.file) {
            return res.status(400).send("Null File");
        }

        const fileBuffer = req.file.buffer;
        const mimeType = req.file.mimetype;

        if (
            mimeType !== "image/jpeg" &&
            mimeType !== "image/png" &&
            mimeType !== "image/jpg"
        ) {
            return res.status(400).send("Invalid File Format");
        }


        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];

        const projID = process.env.SUPABASE_PROJECT_ID;
        const key = process.env.SUPABASE_KEY;

        let extension;

        if (mimeType === "image/png") {
            extension = "png";
        } else {
            extension = "jpg";
        }


        const verified = validateToken(token, jwtAccess);
        if(verified){
            
            const url = `https://${projID}.supabase.co/storage/v1/object/pfps/uid=${verified.uid}-profile-picture.${extension}`;

            console.log("I REACHED HERE");

            const delRes = await fetch(`https://${projID}.supabase.co/storage/v1/object/pfps`, {
                method: "DELETE",
                headers: {
                    "Authorization": `Bearer ${key}`,
                    "apikey": key,
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    prefixes: [`uid=${verified.uid}-profile-picture.png`, `uid=${verified.uid}-profile-picture.jpg`, `uid=${verified.uid}-profile-picture.jpeg`]
                })
            });

            if(!delRes.ok){
                console.log(delRes);
                return res.status(500).send("Profile Picture Resetting Failed");
            }

            const response = await fetch(url, {
                method: "POST",
                headers: {
                    "Authorization": `Bearer ${key}`,
                    "apikey": key,
                    "Content-Type": mimeType,
                    "x-upsert": "true"
                },
                body: fileBuffer
            });


            if(response.ok){
                return res.send("PFP Succuss");
            } else {
                return res.status(500).send("File Upload Failed");
            }

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){

            const url = `https://${projID}.supabase.co/storage/v1/object/pfps/uid=${ver.uid}-profile-picture.${extension}`;


            const delRes = await fetch(url, {
                method: "DELETE",
                headers: {
                    "Authorization": `Bearer ${key}`,
                    "apikey": key,
                    "Content-Type": "application/json"
                },
                // Pass the relative file paths inside an array
                body: JSON.stringify({
                    prefixes: [`uid=${ver.uid}-profile-picture.png`, `uid=${ver.uid}-profile-picture.jpg`, `uid=${ver.uid}-profile-picture.jpeg`]
                })
            });

            if(!delRes.ok){
                return res.status(500).send("Profile Picture Resetting Failed");
            }

            const response = await fetch(url, {
                method: "POST",
                headers: {
                    "Authorization": `Bearer ${key}`,
                    "apikey": key,
                    "Content-Type": mimeType,
                    "x-upsert": "true"
                },
                body: fileBuffer
            });


            if(response.ok){
                return res.send("PFP Succuss");
            } else {
                return res.status(500).send("File Upload Failed");
            }
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log(error);
        return res.status(500).send("Internal Server Error");
    } 
});

app.post("/user/changeResume", resumeUpload.single("document"), async (req, res) => {

    try {
        if (!req.file) {
            return res.status(400).send("Null File");
        }

        const fileBuffer = req.file.buffer;
        const mimeType = req.file.mimetype;

        if (mimeType !== "application/pdf") {
            return res.status(400).send("Invalid File Format");
        }


        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];

        const projID = process.env.SUPABASE_PROJECT_ID;
        const key = process.env.SUPABASE_KEY;


        const verified = validateToken(token, jwtAccess);
        if(verified){
            
            const url = `https://${projID}.supabase.co/storage/v1/object/resumes/uid=${verified.uid}-resume.pdf`;

            const delRes = await fetch(`https://${projID}.supabase.co/storage/v1/object/resumes`, {
                method: "DELETE",
                headers: {
                    "Authorization": `Bearer ${key}`,
                    "apikey": key,
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    prefixes: [`uid=${verified.uid}-resume.pdf`]
                })
            });

            if(!delRes.ok){
                console.log(delRes);
                return res.status(500).send("Resume Resetting Failed");
            }

            const response = await fetch(url, {
                method: "POST",
                headers: {
                    "Authorization": `Bearer ${key}`,
                    "apikey": key,
                    "Content-Type": mimeType,
                    "x-upsert": "true"
                },
                body: fileBuffer
            });


            if(response.ok){
                return res.send("Resume Succuss");
            } else {
                return res.status(500).send("File Upload Failed");
            }

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){

            const url = `https://${projID}.supabase.co/storage/v1/object/resumes/uid=${ver.uid}-resume.pdf`;


            const delRes = await fetch(url, {
                method: "DELETE",
                headers: {
                    "Authorization": `Bearer ${key}`,
                    "apikey": key,
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    prefixes: [`uid=${ver.uid}-resume.pdf`]
                })
            });

            if(!delRes.ok){
                return res.status(500).send("Resume Resetting Failed");
            }

            const response = await fetch(url, {
                method: "POST",
                headers: {
                    "Authorization": `Bearer ${key}`,
                    "apikey": key,
                    "Content-Type": mimeType,
                    "x-upsert": "true"
                },
                body: fileBuffer
            });


            if(response.ok){
                return res.send("Resume Succuss");
            } else {
                return res.status(500).send("File Upload Failed");
            }
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log(error);
        return res.status(500).send("Internal Server Error");
    } 
});

app.get("/user/jobApplicationHistory", async (req, res) => {
    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){
            if(verified.role !== "candidate") return res.status(407).send("Unauthorized");
            const { rows } = await pool.query(
                `SELECT ja.*, j.title, j.description, u.username
                FROM job_applications ja 
                JOIN users u ON  ja.job_poster_uid = u.uid
                JOIN jobs j ON ja.job_uid = j.uid 
                WHERE ja.candidate_uid = $1`,
                [verified.uid]
            );
            if(!rows){
                return res.status(401).send("Data Fetching Failed");
            }
            if(rows.length === 0){
                return res.status(401).send("0 Applications");
            }
            console.log(rows);
            console.log(rows.length);
            return res.send({data: rows, accessToken: generateAccessJWT(verified.uid, verified.role)});
        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){
            const { rows } = await pool.query(`
                SELECT ja.*, j.title, j.description, c.username
                FROM job_applications ja 
                JOIN users u ON ja.candidate_uid = u.uid 
                JOIN users c ON ja.job_poster_uid = c.uid
                JOIN jobs j ON ja.job_uid = j.uid 
                WHERE ja.candidate_uid = $1 AND u.role = 'candidate'
                `, [ver.uid]);
            if(!rows) return res.status(500).send("Application Failed");
            if(rows.rowCount === 0) return res.status(407).send("Unauthorized");
            if(!rows.rows) return res.status(401).send("Data Fetching Failed");
            if(rows.rows.length === 0) return res.status(401).send("0 Applications");
            return res.send({data: rows.rows, accessToken: generateAccessJWT(ver.uid, "candidate")});
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log(error);
        return res.status(500).send("Internal Server Error");
    }
});














app.get("/navigation", async (req, res) => {


    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];
        console.log(token);



        const verified = validateToken(token, jwtAccess);
        if(verified){
            return res.send(verified.role);
        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){
            const {rows} = await pool.query(`
            SELECT * FROM users WHERE uid = $1
            `, [ver.uid]);
            if(!rows || rows.length <= 0){
                return res.status(401).send("Data Fetching Failed");
            }
            return res.send(rows[0].role);
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log("ERROOOOR");
        console.log(error);
        return res.status(401).send("Something went wrong");
    }
});

app.get("/fetchJobs", async (req, res) => {


    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){
            console.log(1);
            if(verified.role !== "employer" && verified.role !== "company") return res.status(401).send("Unauthorized");
            console.log(2);
            const {rows} = await pool.query(`SELECT * FROM jobs WHERE poster_uid = $1`,
                [verified.uid]
            );
            console.log(rows);
            if(!rows) return res.status(500).send("Fetching Failed");
            if(rows.length === 0) return res.send({data: [], accessToken: generateAccessJWT(verified.uid, verified.role)});
            console.log(4);
            rows.forEach(user => delete user.embedding);
            console.log(5);
            return res.send({data: rows, accessToken: generateAccessJWT(verified.uid, verified.role)});

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){
            const {rows: roleRows} = await pool.query(`
            SELECT * FROM users WHERE uid = $1
            `, [ver.uid]);
            if(!roleRows || roleRows.length <= 0){
                return res.status(401).send("Data Fetching Failed");
            }

            if(roleRows[0].role !== "employer" && roleRows[0].role !== "company") return res.status(401).send("Unauthorized");

            const {rows: jobsRows} = await pool.query(`SELECT * FROM jobs WHERE poster_uid = $1`,
                [ver.uid]
            );

            if(!jobsRows) return res.status(500).send("Fetching Failed");
            if(jobsRows.length === 0) return res.send({data: [], accessToken: generateAccessJWT(ver.uid, roleRows[0].role)});

            jobsRows.forEach(user => delete user.embedding);

            return res.send({data: jobsRows, accessToken: generateAccessJWT(ver.uid, roleRows[0].role)});
            
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log("ERROOOOR");
        console.log(error);
        return res.status(401).send("Something went wrong");
    }
});

app.post("/addJob", async (req, res) => {
    let {title, description} = req.body;

    console.log(title, description);

    if(!title || !description || title.length >= 50 || description.length >= 1000 ||
        title.length === 0 || description.length === 0
    ) return res.status(400).send("Invalid Input");

    const cleanTitle = title.replace(/(?!\d)\p{Emoji}/gu, '').trim();
    const cleanDesc = description.replace(/(?!\d)\p{Emoji}/gu, '').trim();

    console.log(title, description);


    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){
            if(verified.role !== "company") return res.status(401).send("Unauthorized");

            const embedding = await str_to_vec(description);
            const stringEmbed = JSON.stringify(embedding);

            console.log(stringEmbed);

            const {rows} = await pool.query(`INSERT INTO jobs (poster_uid, title, description, embedding)
                VALUES ($1, $2, $3, $4) RETURNING uid`, [verified.uid, cleanTitle, cleanDesc, stringEmbed]
            );

            console.log(rows);

            if(!rows) return res.status(500).send("Fetching Failed");
            if(rows.length === 0) return res.status(404).send("Empty Data");


            return res.send({uid: rows[0].uid, title: cleanTitle, description: cleanDesc});

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){
            const {rows: roleRows} = await pool.query(`
            SELECT * FROM users WHERE uid = $1
            `, [ver.uid]);
            if(!roleRows || roleRows.length <= 0){
                return res.status(401).send("Data Fetching Failed");
            }

            if(roleRows[0].role !== "company") return res.status(401).send("Unauthorized");

            const embedding = await str_to_vec(description);
            const stringEmbed = JSON.stringify(embedding);

            const {rows: jobRows} = pool.query(`INSERT INTO jobs (poster_uid, title, description, embedding)
                VALUES ($1, $2, $3, $4) RETURNING uid`, [ver.uid, cleanTitle, cleanDesc, stringEmbed]
            );

            if(!jobRows) return res.status(500).send("Fetching Failed");
            if(jobRows.length === 0) return res.status(404).send("Empty Data");


            return res.send({uid: jobRows[0].uid, title: cleanTitle, desc: cleanDesc});
            
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log("ERROOOOR");
        console.log(error);
        return res.status(401).send("Something went wrong");
    }
});

app.get("/jobRecommendations", async (req, res) => {
    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];

        console.log("-----------");
        console.log(token);


        const verified = validateToken(token, jwtAccess);
        if(verified){
            let user = {};
            const cachedAcc = JSON.parse(await redisClient.get(`user:${verified.uid}`));
            if(cachedAcc?.uid){
                if(cachedAcc.role !== "candidate") return res.status(401).send("Unauthorized");
                user = cachedAcc;
            } else {
                const {rows} = await pool.query(`SELECT * FROM users WHERE uid = $1`,
                    [verified.uid]
                );
                if(!rows) return res.status(500).send("Fetching Failed");
                if(rows.length === 0) return res.status(404).send("User doesn't exist");
                if(rows[0].role !== "candidate") return res.status(401).send("Unauthorized");
                user = rows[0];
            }

            if(!user.embedding){
                return res.status(404).send("Embedding doesn't exist");
            }
            if(!user.bio || user.bio.length === 0){
                return res.status(404).send("The information necessary doesn't exist");
            }

            const {rows: jobsRows} = await pool.query(`SELECT *, embedding <=> $1 as distance FROM jobs ORDER BY distance ASC LIMIT 10`, [user.embedding]);

            if(!jobsRows) return res.status(500).send("Fetching Failed");
            if(jobsRows.length === 0) return res.status(404).send("No jobs exist");



            const cached = JSON.parse(await redisClient.get(`userJobRecommendations:${verified.uid}`));
            if(cached?.uid){
                console.log()
                 return res.send({data: JSON.parse(cached), accessToken: generateAccessJWT(verified.uid, user.role)});
            } else {
                const {rows: jobsRows} = await pool.query(`SELECT *, embedding <=> $1 as distance FROM jobs ORDER BY distance ASC LIMIT 10`, [user.embedding]);
                if(!jobsRows) return res.status(500).send("Fetching Failed");
                if(jobsRows.length === 0) return res.status(404).send("No jobs exist");
                await redisClient.set(`userJobRecommendations:${verified.uid}`, JSON.stringify(jobsRows));
                await redisClient.expire(`userJobRecommendations:${verified.uid}`, redis_recommendation_TTL);
                return res.send({data: jobsRows, accessToken: generateAccessJWT(verified.uid, user.role)});
            }

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){
            let user = {};
            const cachedAcc = JSON.parse(await redisClient.get(`user:${ver.uid}`));
            if(cachedAcc?.uid){
                if(cachedAcc.role !== "candidate") return res.status(401).send("Unauthorized");
                user = cachedAcc;
            } else {
                const {rows} = await pool.query(`SELECT * FROM users WHERE uid = $1`,
                    [ver.uid]
                );
                if(!rows) return res.status(500).send("Fetching Failed");
                if(rows.length === 0) return res.status(404).send("User doesn't exist");
                if(rows[0].role !== "candidate") return res.status(401).send("Unauthorized");
                user = rows[0];
            }
            

            if(!user.embedding){
                return res.status(404).send("Embedding doesn't exist");
            }
            if(!user.bio || user.bio.length === 0){
                return res.status(404).send("The information necessary doesn't exist");
            }

            const cached = JSON.parse(await redisClient.get(`userJobRecommendations:${ver.uid}`));
            if(cached?.uid){
                 return res.send({data: JSON.parse(cached), accessToken: generateAccessJWT(ver.uid, user.role)});
            } else {
                const {rows: jobsRows} = await pool.query(`SELECT *, embedding <=> $1 as distance FROM jobs ORDER BY distance ASC LIMIT 10`, [user.embedding]);
                if(!jobsRows) return res.status(500).send("Fetching Failed");
                if(jobsRows.length === 0) return res.status(404).send("No jobs exist");
                await redisClient.set(`userJobRecommendations:${ver.uid}`, JSON.stringify(jobsRows));
                await redisClient.expire(`userJobRecommendations:${ver.uid}`, redis_recommendation_TTL);
                return res.send({data: jobsRows, accessToken: generateAccessJWT(ver.uid, user.role)});
            }

            
            
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log(error);
        return res.status(401).send("Something went wrong");
    }
});



app.post("/applyJob", async (req, res) => {

    let {uid, poster_uid} = req.body;
    uid = parseInt(uid);
    poster_uid = parseInt(poster_uid);
    if(isNaN(uid) || isNaN(poster_uid)){
        return res.status(401).send("Invalid UIDs");
    }


    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){
            const rows = await pool.query(`
                INSERT INTO job_applications (candidate_uid, job_uid, job_poster_uid)
                SELECT u.uid, $2, $3
                FROM users u
                WHERE u.uid = $1 AND u.role = 'candidate';
            `, [verified.uid, uid, poster_uid]);
            if(!rows) return res.status(500).send("Application Failed");
            if(rows.rowCount === 0) return res.status(407).send("Unauthorized");
            return res.send("Good");

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){
            const rows = await pool.query(`
                INSERT INTO job_applications (candidate_uid, job_uid, job_poster_uid)
                SELECT u.uid, $2, $3
                FROM users u
                WHERE u.uid = $1 AND u.role = 'candidate';
            `, [ver.uid, uid, poster_uid]);
            if(!rows) return res.status(500).send("Application Failed");
            if(rows.rowCount === 0) return res.status(407).send("Unauthorized");
            return res.send("Good");
            
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {

        if (error.code === '23505') {
            return res.status(409).send("Already applied");
        }
        console.log("ERROOOOR");
        console.log(error);
        return res.status(500).send("Something went wrong");
    }

});





app.post("/search", async (req, res) => {

    let {query} = req.body;
    if(!query || query.length === 0){
        return res.status(401).send("Empty Query Not Accepted");
    }
    if(query.length > 255){
        return res.status(401).send("Query Exceeds 255 Characters");
    }


    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){
            const { rows } = await pool.query(`
                SELECT 
                    p.*,
                    u.username
                FROM posts p
                JOIN users u ON p.poster_uid = u.uid
                WHERE p.search_vector @@ plainto_tsquery('simple', $1)
                LIMIT 50;
            `, [query]);
            console.log(rows);
            if(!rows) return res.status(500).send("Fetching Failed");
            if(rows.length === 0) return res.send({data: []});
            return res.send({data: rows});

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){
            const { rows } = await pool.query(`
                SELECT 
                    p.*,
                    u.username
                FROM posts p
                JOIN users u ON p.poster_uid = u.uid
                WHERE p.search_vector @@ plainto_tsquery('simple', $1)
                LIMIT 50;
            `, [query]);

            if(!rows) return res.status(500).send("Fetching Failed");
            if(rows.length === 0) return res.send({data: []});


            return res.send({data: rows});
            
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log("ERROOOOR");
        console.log(error);
        return res.status(500).send("Something went wrong");
    }
});





app.post("/addPost", async (req, res) => {
    let {title, description} = req.body;

    if(!title || !description || title.length >= 50 || description.length >= 1000 ||
        title.length === 0 || description.length === 0
    ) return res.status(400).send("Invalid Input");

    const cleanTitle = title.replace(/(?!\d)\p{Emoji}/gu, '').trim();
    const cleanDesc = description.replace(/(?!\d)\p{Emoji}/gu, '').trim();



    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){

            const {rows} = await pool.query(`INSERT INTO posts (poster_uid, title, description)
                VALUES ($1, $2, $3) RETURNING *`, [verified.uid, cleanTitle, cleanDesc]
            );

            if(!rows) return res.status(500).send("Fetching Failed");
            if(rows.length === 0) return res.status(404).send("Empty Data");


            return res.send(rows[0]);

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){

            const {rows: postRows} = pool.query(`INSERT INTO posts (poster_uid, title, description)
                VALUES ($1, $2, $3) RETURNING *`, [ver.uid, cleanTitle, cleanDesc]
            );

            if(!postRows) return res.status(500).send("Fetching Failed");
            if(postRows.length === 0) return res.status(404).send("Empty Data");


            return res.send(postRows[0]);
            
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log("ERROOOOR");
        console.log(error);
        return res.status(401).send("Something went wrong");
    }
});





app.get("/fetchPosts", async (req, res) => {


    try {
        const author = req.header("Authorization");
        if (!author) {
            return res.status(401).send("No token");
        }

        const tokenArr = author.split(" ");
        if(tokenArr.length < 2) return res.status(401).send("Invalid Token");

        const token = tokenArr[1];



        const verified = validateToken(token, jwtAccess);
        if(verified){
            const { rows } = await pool.query(`
                SELECT 
                    p.*,
                    u.username
                FROM posts p
                JOIN users u ON p.poster_uid = u.uid
                WHERE p.uid >= floor(random() * (SELECT max(uid) FROM posts))
                ORDER BY p.uid
                LIMIT 50;
                `);
            console.log(rows);
            if(!rows) return res.status(500).send("Fetching Failed");
            if(rows.length === 0) return res.send({data: []});
            return res.send({data: rows, uid: verified.uid});

        } else {
            console.log("access token invalid");
        }

        const ver = validateToken(token, jwtRefresh);
        if(ver){
            const { rows } = await pool.query(`
                SELECT 
                    p.*,
                    u.username
                FROM posts p
                JOIN users u ON p.poster_uid = u.uid
                WHERE p.uid >= floor(random() * (SELECT max(uid) FROM posts))
                ORDER BY p.uid
                LIMIT 50;
                `);

            if(!rows) return res.status(500).send("Fetching Failed");
            if(rows.length === 0) return res.send({data: []});


            return res.send({data: rows, uid: ver.uid});
            
        } else {
            return res.status(401).send("Invalid Token");
        }
        


    } catch (error) {
        console.log("ERROOOOR");
        console.log(error);
        return res.status(500).send("Something went wrong");
    }
});





app.listen(Number(process.env.PORT) || 5432, '0.0.0.0', async () => {
    console.log("Server running on port 5000");
    console.log("We shall nkhdmok!");
});