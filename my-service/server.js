const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const db = require('./db');

const app = express();
const SECRET = process.env.SECRET || 'my-secret-key';

app.use(express.json());



function auth(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader) return res.status(401).json({ error: 'Токен не предоставлен' });
    const token = authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Неверный формат токена' });
    try {
        const decoded = jwt.verify(token, SECRET);
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(401).json({ error: 'Недействительный или просроченный токен' });
    }
}

function checkRole(...allowedRoles) {
    return (req, res, next) => {
        if (!req.user) return res.status(401).json({ error: 'Не авторизован' });
        if (!allowedRoles.includes(req.user.role)) {
            return res.status(403).json({ error: 'Доступ запрещён: недостаточно прав' });
        }
        next();
    };
}


app.post('/api/auth/register', (req, res) => {
    try {
        const { username, email, password, bio } = req.body;
        if (!username || !email || !password) {
            return res.status(400).json({ error: 'Требуются имя пользователя, email и пароль' });
        }
        const salt = bcrypt.genSaltSync(10);
        const hash = bcrypt.hashSync(password, salt);
        const role = 'user';
        const stmt = db.prepare(`
            INSERT INTO users (username, email, password, role, bio)
            VALUES (?, ?, ?, ?, ?)
        `);
        const info = stmt.run(username, email, hash, role, bio || null);
        const newUser = db.prepare('SELECT id, username, email, role, bio, createdAt FROM users WHERE id = ?').get(info.lastInsertRowid);
        res.status(201).json({ message: 'Пользователь зарегистрирован', user: newUser });
    } catch (err) {
        if (err.message.includes('UNIQUE')) return res.status(400).json({ error: 'Имя пользователя или email уже существует' });
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка сервера' });
    }
});

app.post('/api/auth/login', (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) return res.status(400).json({ error: 'Требуются имя пользователя и пароль' });
        const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
        if (!user) return res.status(401).json({ error: 'Неверные учётные данные' });
        const valid = bcrypt.compareSync(password, user.password);
        if (!valid) return res.status(401).json({ error: 'Неверные учётные данные' });
        const { password: _, ...userWithoutPassword } = user;
        const token = jwt.sign(userWithoutPassword, SECRET, { expiresIn: '24h' });
        res.status(200).json({ message: 'Вход выполнен успешно', token });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка сервера' });
    }
});

app.get('/api/auth/profile', auth, (req, res) => {
    const { password, exp, iat, ...safeUser } = req.user;
    res.status(200).json(safeUser);
});

app.put('/api/auth/profile', auth, (req, res) => {
    try {
        const { username, bio } = req.body;
        if (!username && !bio) return res.status(400).json({ error: 'Нет данных для обновления' });
        const updates = [];
        const values = [];
        if (username) { updates.push('username = ?'); values.push(username); }
        if (bio !== undefined) { updates.push('bio = ?'); values.push(bio); }
        values.push(req.user.id);
        db.prepare(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`).run(...values);
        const updated = db.prepare('SELECT id, username, email, role, bio, createdAt FROM users WHERE id = ?').get(req.user.id);
        res.status(200).json(updated);
    } catch (err) {
        if (err.message.includes('UNIQUE')) return res.status(400).json({ error: 'Имя пользователя уже занято' });
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});



app.get('/api/movies', (req, res) => {
    try {
        let { genre, director, year, sortBy, page = 1, limit = 10 } = req.query;
        page = parseInt(page); limit = parseInt(limit);
        let query = `
            SELECT DISTINCT m.*, u.username as addedBy
            FROM movies m
            JOIN users u ON m.createdBy = u.id
            LEFT JOIN movie_genre mg ON m.id = mg.movieId
            LEFT JOIN genres g ON mg.genreId = g.id
            WHERE 1=1
        `;
        const params = [];
        if (genre) {
            query += ` AND g.name = ?`;
            params.push(genre);
        }
        if (director) {
            query += ` AND m.director = ?`;
            params.push(director);
        }
        if (year) {
            query += ` AND m.year = ?`;
            params.push(year);
        }
        let orderBy = 'm.id DESC';
        if (sortBy === 'year') orderBy = 'm.year DESC';
        else if (sortBy === 'title') orderBy = 'm.title ASC';
        query += ` ORDER BY ${orderBy} LIMIT ? OFFSET ?`;
        params.push(limit, (page-1)*limit);
        const movies = db.prepare(query).all(...params);
        for (let movie of movies) {
            const genres = db.prepare(`
                SELECT g.id, g.name FROM genres g
                JOIN movie_genre mg ON mg.genreId = g.id
                WHERE mg.movieId = ?
            `).all(movie.id);
            movie.genres = genres;
        }
        res.status(200).json({ movies, page, limit });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.get('/api/movies/:id', (req, res) => {
    try {
        const movie = db.prepare(`
            SELECT m.*, u.username as addedBy
            FROM movies m
            JOIN users u ON m.createdBy = u.id
            WHERE m.id = ?
        `).get(req.params.id);
        if (!movie) return res.status(404).json({ error: 'Фильм не найден' });
        const genres = db.prepare(`
            SELECT g.id, g.name FROM genres g
            JOIN movie_genre mg ON mg.genreId = g.id
            WHERE mg.movieId = ?
        `).all(movie.id);
        movie.genres = genres;
        const reviews = db.prepare(`
            SELECT r.*, u.username as author,
                   (SELECT COUNT(*) FROM likes WHERE reviewId = r.id) as likesCount
            FROM reviews r
            JOIN users u ON r.userId = u.id
            WHERE r.movieId = ? AND r.status = 'approved'
            ORDER BY r.createdAt DESC
        `).all(movie.id);
        movie.reviews = reviews;
        res.status(200).json(movie);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.post('/api/movies', auth, (req, res) => {
    try {
        const { title, director, year, country, description, posterUrl, genreIds } = req.body;
        if (!title || !director) return res.status(400).json({ error: 'Требуются название и режиссёр' });
        const stmt = db.prepare(`
            INSERT INTO movies (title, director, year, country, description, posterUrl, createdBy)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        `);
        const info = stmt.run(title, director, year || null, country || null, description || null, posterUrl || null, req.user.id);
        const movieId = info.lastInsertRowid;
        if (genreIds && Array.isArray(genreIds)) {
            const insertGenre = db.prepare('INSERT INTO movie_genre (movieId, genreId) VALUES (?, ?)');
            for (let gid of genreIds) {
                insertGenre.run(movieId, gid);
            }
        }
        const newMovie = db.prepare('SELECT * FROM movies WHERE id = ?').get(movieId);
        res.status(201).json(newMovie);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.put('/api/movies/:id', auth, (req, res) => {
    try {
        const movie = db.prepare('SELECT * FROM movies WHERE id = ?').get(req.params.id);
        if (!movie) return res.status(404).json({ error: 'Фильм не найден' });
        if (req.user.role === 'user' && movie.createdBy !== req.user.id) {
            return res.status(403).json({ error: 'Вы можете редактировать только свои фильмы' });
        }
        const { title, director, year, country, description, posterUrl, genreIds } = req.body;
        const updates = [], values = [];
        if (title !== undefined) { updates.push('title = ?'); values.push(title); }
        if (director !== undefined) { updates.push('director = ?'); values.push(director); }
        if (year !== undefined) { updates.push('year = ?'); values.push(year); }
        if (country !== undefined) { updates.push('country = ?'); values.push(country); }
        if (description !== undefined) { updates.push('description = ?'); values.push(description); }
        if (posterUrl !== undefined) { updates.push('posterUrl = ?'); values.push(posterUrl); }
        if (updates.length) {
            values.push(req.params.id);
            db.prepare(`UPDATE movies SET ${updates.join(', ')} WHERE id = ?`).run(...values);
        }
        if (genreIds && Array.isArray(genreIds)) {
            db.prepare('DELETE FROM movie_genre WHERE movieId = ?').run(req.params.id);
            const insert = db.prepare('INSERT INTO movie_genre (movieId, genreId) VALUES (?, ?)');
            for (let gid of genreIds) insert.run(req.params.id, gid);
        }
        const updated = db.prepare('SELECT * FROM movies WHERE id = ?').get(req.params.id);
        res.status(200).json(updated);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.delete('/api/movies/:id', auth, checkRole('moderator', 'admin'), (req, res) => {
    try {
        const movie = db.prepare('SELECT * FROM movies WHERE id = ?').get(req.params.id);
        if (!movie) return res.status(404).json({ error: 'Фильм не найден' });
        db.prepare('DELETE FROM movies WHERE id = ?').run(req.params.id);
        res.status(200).json({ message: 'Фильм удалён' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});



app.get('/api/genres', (req, res) => {
    try {
        const genres = db.prepare('SELECT * FROM genres ORDER BY name').all();
        res.status(200).json(genres);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.post('/api/genres', auth, checkRole('moderator', 'admin'), (req, res) => {
    try {
        const { name } = req.body;
        if (!name) return res.status(400).json({ error: 'Требуется название жанра' });
        const stmt = db.prepare('INSERT INTO genres (name) VALUES (?)');
        const info = stmt.run(name);
        const newGenre = db.prepare('SELECT * FROM genres WHERE id = ?').get(info.lastInsertRowid);
        res.status(201).json(newGenre);
    } catch (err) {
        if (err.message.includes('UNIQUE')) return res.status(400).json({ error: 'Жанр уже существует' });
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.delete('/api/genres/:id', auth, checkRole('admin'), (req, res) => {
    try {
        const genre = db.prepare('SELECT * FROM genres WHERE id = ?').get(req.params.id);
        if (!genre) return res.status(404).json({ error: 'Жанр не найден' });
        db.prepare('DELETE FROM genres WHERE id = ?').run(req.params.id);
        res.status(200).json({ message: 'Жанр удалён' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});



app.post('/api/movies/:id/reviews', auth, (req, res) => {
    try {
        const movieId = req.params.id;
        const { rating, title, body } = req.body;
        if (!rating || !title || !body) return res.status(400).json({ error: 'Требуются оценка, заголовок и текст рецензии' });
        if (rating < 1 || rating > 10) return res.status(400).json({ error: 'Оценка должна быть от 1 до 10' });
        const movie = db.prepare('SELECT id FROM movies WHERE id = ?').get(movieId);
        if (!movie) return res.status(404).json({ error: 'Фильм не найден' });
        const stmt = db.prepare(`
            INSERT INTO reviews (movieId, userId, rating, title, body, status)
            VALUES (?, ?, ?, ?, ?, 'pending')
        `);
        const info = stmt.run(movieId, req.user.id, rating, title, body);
        const newReview = db.prepare('SELECT * FROM reviews WHERE id = ?').get(info.lastInsertRowid);
        res.status(201).json(newReview);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.get('/api/movies/:id/reviews', (req, res) => {
    try {
        const movieId = req.params.id;
        const reviews = db.prepare(`
            SELECT r.*, u.username as author,
                   (SELECT COUNT(*) FROM likes WHERE reviewId = r.id) as likesCount
            FROM reviews r
            JOIN users u ON r.userId = u.id
            WHERE r.movieId = ? AND r.status = 'approved'
            ORDER BY r.createdAt DESC
        `).all(movieId);
        res.status(200).json(reviews);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.delete('/api/reviews/:id', auth, (req, res) => {
    try {
        const review = db.prepare('SELECT * FROM reviews WHERE id = ?').get(req.params.id);
        if (!review) return res.status(404).json({ error: 'Рецензия не найдена' });
        if (req.user.role === 'user' && review.userId !== req.user.id) {
            return res.status(403).json({ error: 'Вы можете удалять только свои рецензии' });
        }
        db.prepare('DELETE FROM reviews WHERE id = ?').run(req.params.id);
        res.status(200).json({ message: 'Рецензия удалена' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.patch('/api/reviews/:id/status', auth, checkRole('moderator', 'admin'), (req, res) => {
    try {
        const { status } = req.body;
        if (!['approved', 'rejected'].includes(status)) {
            return res.status(400).json({ error: 'Статус должен быть "approved" или "rejected"' });
        }
        const review = db.prepare('SELECT * FROM reviews WHERE id = ?').get(req.params.id);
        if (!review) return res.status(404).json({ error: 'Рецензия не найдена' });
        db.prepare('UPDATE reviews SET status = ? WHERE id = ?').run(status, req.params.id);
        const statusText = status === 'approved' ? 'одобрена' : 'отклонена';
        res.status(200).json({ message: `Рецензия ${statusText}` });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});



app.post('/api/reviews/:id/like', auth, (req, res) => {
    try {
        const reviewId = req.params.id;
        const review = db.prepare('SELECT id FROM reviews WHERE id = ?').get(reviewId);
        if (!review) return res.status(404).json({ error: 'Рецензия не найдена' });
        try {
            db.prepare('INSERT INTO likes (reviewId, userId) VALUES (?, ?)').run(reviewId, req.user.id);
            res.status(201).json({ message: 'Лайк добавлен' });
        } catch (err) {
            if (err.message.includes('UNIQUE')) return res.status(400).json({ error: 'Вы уже поставили лайк' });
            throw err;
        }
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.delete('/api/reviews/:id/like', auth, (req, res) => {
    try {
        const reviewId = req.params.id;
        const result = db.prepare('DELETE FROM likes WHERE reviewId = ? AND userId = ?').run(reviewId, req.user.id);
        if (result.changes === 0) return res.status(404).json({ error: 'Лайк не найден' });
        res.status(200).json({ message: 'Лайк удалён' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});



app.get('/api/admin/users', auth, checkRole('admin'), (req, res) => {
    try {
        const users = db.prepare('SELECT id, username, email, role, bio, createdAt FROM users').all();
        res.status(200).json(users);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.patch('/api/admin/users/:id/role', auth, checkRole('admin'), (req, res) => {
    try {
        const { role } = req.body;
        if (!['user', 'moderator', 'admin'].includes(role)) {
            return res.status(400).json({ error: 'Неверная роль' });
        }
        const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
        if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
        if (user.id === req.user.id) return res.status(400).json({ error: 'Нельзя изменить свою собственную роль' });
        db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, req.params.id);
        res.status(200).json({ message: 'Роль обновлена' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.delete('/api/admin/users/:id', auth, checkRole('admin'), (req, res) => {
    try {
        const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
        if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
        if (user.id === req.user.id) return res.status(400).json({ error: 'Нельзя удалить самого себя' });
        db.prepare('DELETE FROM users WHERE id = ?').run(req.params.id);
        res.status(200).json({ message: 'Пользователь удалён' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

app.get('/api/admin/reviews/pending', auth, checkRole('moderator', 'admin'), (req, res) => {
    try {
        const pending = db.prepare(`
            SELECT r.*, u.username as author, m.title as movieTitle
            FROM reviews r
            JOIN users u ON r.userId = u.id
            JOIN movies m ON r.movieId = m.id
            WHERE r.status = 'pending'
            ORDER BY r.createdAt ASC
        `).all();
        res.status(200).json(pending);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Внутренняя ошибка' });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Сервер запущен на порту ${PORT}`));