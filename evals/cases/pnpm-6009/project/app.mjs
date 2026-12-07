import express from 'express';
import debug from 'debug';
const log = debug('app');
console.log('express', typeof express, 'debug', typeof log);
