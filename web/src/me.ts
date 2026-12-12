import { createContext, useContext } from 'react';
import type { Me } from './api';
export const MeContext = createContext<Me>(null!);
export const useMe = () => useContext(MeContext);
