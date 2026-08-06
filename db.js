import {Pool} from "pg";


const pool = new Pool({
    user: process.env.USER,
    host: process.env.HOST,
    database: process.env.DATABASE,
    password: process.env.PGPASSWORD,
    port: process.env.PORT ? Number(process.env.PORT) : 5432
});


export default pool;