
import express from 'express';
import cors from 'cors';
import morgan from 'morgan';
import dotenv from 'dotenv';
import authRouter from './routers/authRouter.js';    //  lấy router auth

//  load biến môi trường từ file .env
dotenv.config();


const app = express();  //  tạo app

const PORT = process.env.PORT || 3006;                 //  port service

app.use(cors());

app.use(express.json());

app.use(morgan('dev'));

app.use('/auth', authRouter);


app.listen(PORT, () => {
  console.log(`Auth service listening on port ${PORT}`);
});
