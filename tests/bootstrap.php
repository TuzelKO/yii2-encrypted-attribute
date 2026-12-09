<?php

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../vendor/yiisoft/yii2/Yii.php';

new \yii\console\Application([
    'id'         => 'test',
    'basePath'   => __DIR__,
    'components' => [
        'db' => [
            'class' => \yii\db\Connection::class,
            'dsn'   => 'sqlite::memory:',
        ],
        'utf16' => [
            'class' => \yii\db\Connection::class,
            'dsn'   => 'sqlite::memory:',
        ],
    ],
]);

\Yii::$app->db->createCommand(
    'CREATE TABLE vault (
        id     INTEGER PRIMARY KEY AUTOINCREMENT,
        secret TEXT DEFAULT NULL,
        token  TEXT DEFAULT NULL,
        note   TEXT DEFAULT NULL
    )'
)->execute();

\Yii::$app->db->createCommand(
    'CREATE TABLE composite_vault (
        id_a   INTEGER NOT NULL,
        id_b   INTEGER NOT NULL,
        secret TEXT DEFAULT NULL,
        PRIMARY KEY (id_a, id_b)
    )'
)->execute();

\Yii::$app->db->createCommand(
    'CREATE TABLE uuid_vault (
        id     TEXT PRIMARY KEY,
        secret TEXT DEFAULT NULL
    )'
)->execute();

\Yii::$app->db->createCommand(
    'CREATE TABLE nocase_vault (
        id     INTEGER PRIMARY KEY AUTOINCREMENT,
        secret TEXT COLLATE NOCASE DEFAULT NULL
    )'
)->execute();

\Yii::$app->db->createCommand(
    'CREATE TABLE cas_alias_vault (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        __ea_cas_0 TEXT DEFAULT NULL
    )'
)->execute();

\Yii::$app->utf16->createCommand("PRAGMA encoding = 'UTF-16le'")->execute();
\Yii::$app->utf16->createCommand(
    'CREATE TABLE utf16_vault (
        id     INTEGER PRIMARY KEY AUTOINCREMENT,
        secret TEXT DEFAULT NULL
    )'
)->execute();