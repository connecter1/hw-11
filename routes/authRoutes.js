import { Router } from 'express';
import { register, login } from '../controllers/authController.js';
import { userUpload } from '../middleware/upload.js';

const router = Router();

router.post('/register', userUpload.single('profilePicture'), register);

router.post('/login', login);

export default router;